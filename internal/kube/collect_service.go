package kube

import (
	"context"
	"fmt"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
)

func (b *Backend) collectService(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "service", target.Namespace, target, serviceMaxReads, onEvent)
	defer cancel()
	defer func() { c.caseData.FinishedAt = time.Now().UTC() }()

	namespace, err := b.scope("services", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		msg := "A valid Service name and namespace are required"
		if err != nil {
			msg = err.Error()
		}
		c.gap("Target Service", "kubernetes/services", target, "", msg)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Service routing inspection examines captured Service spec, EndpointSlices, and selector-matched Pods; it does not send live network traffic")

	query := fmt.Sprintf("GET service namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	svc, obs := captureRead(c, "Service snapshot", "kubernetes/services", target, query, func(ctx context.Context) (*corev1.Service, error) {
		return b.client.CoreV1().Services(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if svc == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("services", svc.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected Service identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, svc.ResourceVersion
	c.resource(obs, serviceResource(svc))
	c.objectEvents("Service events", actual, namespace, svc.UID)

	// Read Service-filtered EndpointSlices.
	esSelector := equalitySelectorString(map[string]string{discoveryv1.LabelServiceName: svc.Name})
	esQuery := fmt.Sprintf("LIST endpointslices namespace=%s label_selector=%s limit=30", namespace, esSelector)
	esList, esObs := captureRead(c, "Service EndpointSlices", "kubernetes/endpointslices", actual, esQuery, func(ctx context.Context) (*discoveryv1.EndpointSliceList, error) {
		return b.client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{LabelSelector: esSelector, Limit: 30})
	})
	totalEndpoints, readyEndpoints := 0, 0
	esCaptured := false
	if esList == nil {
		c.add(esObs)
	} else {
		esCaptured = true
		slices := make([]core.Resource, 0, len(esList.Items))
		for i := range esList.Items {
			item := &esList.Items[i]
			if item.Namespace != namespace || item.Labels[discoveryv1.LabelServiceName] != svc.Name {
				continue
			}
			for _, ep := range item.Endpoints {
				totalEndpoints++
				if ep.Conditions.Ready != nil && *ep.Conditions.Ready {
					readyEndpoints++
				}
			}
			r := endpointSliceResource(item)
			slices = append(slices, r)
			c.addResource(r)
		}
		truncated := esList.Continue != "" || len(esList.Items) >= 30
		esObs.State, esObs.ResourceVersion = "sampled", esList.ResourceVersion
		if truncated {
			c.limit("EndpointSlices list was bounded; additional slices may exist")
		}
		esObs.Payload = c.json(map[string]any{
			"endpointslices":  slices,
			"slice_count":     len(slices),
			"endpoint_count":  totalEndpoints,
			"ready_endpoints": readyEndpoints,
			"truncated":       truncated,
		}, &esObs)
		c.add(esObs)
	}

	// Read selector-matched Pods (unless selectorless).
	var matchedPods []corev1.Pod
	podsCaptured := false
	if len(svc.Spec.Selector) == 0 {
		c.gap("Selector-matched Pods", "kubernetes/pods", actual, "Match Service selector", "Service has no pod selector; it may use ExternalName or manually managed EndpointSlices")
	} else {
		podSelector := equalitySelectorString(svc.Spec.Selector)
		podQuery := fmt.Sprintf("LIST pods namespace=%s label_selector=%s limit=30", namespace, podSelector)
		podList, podObs := captureRead(c, "Selector-matched Pods", "kubernetes/pods", actual, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
			return b.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: podSelector, Limit: 30})
		})
		if podList == nil {
			c.add(podObs)
		} else {
			podsCaptured = true
			podResources := make([]core.Resource, 0, len(podList.Items))
			readyPods := 0
			for i := range podList.Items {
				item := &podList.Items[i]
				if item.Namespace != namespace {
					continue
				}
				matchedPods = append(matchedPods, *item)
				if podReady(item) {
					readyPods++
				}
				r := podResource(item)
				podResources = append(podResources, r)
				c.addResource(r)
			}
			truncated := podList.Continue != "" || len(podList.Items) >= 30
			podObs.State, podObs.ResourceVersion = "sampled", podList.ResourceVersion
			if truncated {
				c.limit("Selector-matched Pods page was bounded; additional matching pods may exist")
			}
			podObs.Payload = c.json(map[string]any{
				"pods":          podResources,
				"matched_count": len(matchedPods),
				"ready_count":   readyPods,
				"truncated":     truncated,
			}, &podObs)
			c.add(podObs)
		}
	}

	// Deterministic routing analysis computed strictly from captured state.
	analysis := analyzeServiceRouting(svc, matchedPods, podsCaptured, esCaptured, totalEndpoints, readyEndpoints)
	analysisObs := core.Observation{
		Title:  "Service routing analysis",
		Source: "kubix/routing-analysis",
		Ref:    actual,
		Query:  "Deterministic comparison of captured Service ports/selector, EndpointSlices, and Pods",
		State:  "captured",
		Format: "json",
	}
	analysisObs.Payload = c.json(analysis, &analysisObs)
	c.add(analysisObs)

	// Final Service identity check.
	final, identity := captureRead(c, "Service identity verification", "kubernetes/services", actual, query, func(ctx context.Context) (*corev1.Service, error) {
		return b.client.CoreV1().Services(namespace).Get(ctx, svc.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != svc.UID || final.Name != svc.Name || final.Namespace != namespace {
		c.changed(identity, string(svc.UID), string(final.UID), "Service was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": svc.UID, "observed_uid": final.UID, "initial_resource_version": svc.ResourceVersion, "final_resource_version": final.ResourceVersion}, &identity)
		c.add(identity)
	}
	return c.caseData
}

func podReady(pod *corev1.Pod) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func analyzeServiceRouting(svc *corev1.Service, pods []corev1.Pod, podsCaptured, esCaptured bool, totalEndpoints, readyEndpoints int) map[string]any {
	findings := []string{}
	portMismatches := []map[string]any{}
	readyPods := 0
	for i := range pods {
		if podReady(&pods[i]) {
			readyPods++
		}
	}

	if len(svc.Spec.Selector) > 0 && podsCaptured {
		if len(pods) == 0 {
			findings = append(findings, "No Pods matched the Service selector in this bounded page")
		} else if readyPods == 0 {
			findings = append(findings, fmt.Sprintf("%d matching Pod(s) found, but 0 are Ready", len(pods)))
		}
		if len(pods) > 0 {
			portMismatches = findTargetPortMismatches(svc.Spec.Ports, pods)
			for _, mm := range portMismatches {
				findings = append(findings, fmt.Sprintf("Service port %v targets %v, which is not declared on any matching Pod container", mm["service_port"], mm["target_port"]))
			}
		}
	}
	if esCaptured {
		if totalEndpoints == 0 {
			findings = append(findings, "EndpointSlices contain 0 endpoints for this Service")
		} else if readyEndpoints == 0 {
			findings = append(findings, fmt.Sprintf("EndpointSlices list %d endpoint(s), but 0 are Ready", totalEndpoints))
		}
	}

	healthy := len(findings) == 0 && esCaptured && readyEndpoints > 0 && (len(svc.Spec.Selector) == 0 || (podsCaptured && readyPods > 0))
	return map[string]any{
		"healthy":         healthy,
		"matched_pods":    len(pods),
		"ready_pods":      readyPods,
		"total_endpoints": totalEndpoints,
		"ready_endpoints": readyEndpoints,
		"port_mismatches": portMismatches,
		"findings":        findings,
	}
}

func findTargetPortMismatches(svcPorts []corev1.ServicePort, pods []corev1.Pod) []map[string]any {
	declaredNums := map[int32]bool{}
	declaredNames := map[string]bool{}
	anyDeclared := false
	for _, pod := range pods {
		for _, c := range pod.Spec.Containers {
			for _, p := range c.Ports {
				anyDeclared = true
				declaredNums[p.ContainerPort] = true
				if p.Name != "" {
					declaredNames[p.Name] = true
				}
			}
		}
	}
	if !anyDeclared {
		// Containers may listen on ports without declaring containerPort in the Pod spec;
		// only flag numeric/named mismatches when containers declare ports, or always flag
		// named targetPorts that no container declares.
		mismatches := []map[string]any{}
		for _, sp := range svcPorts {
			if sp.TargetPort.Type == intstr.String && sp.TargetPort.StrVal != "" {
				mismatches = append(mismatches, map[string]any{
					"service_port": sp.Port,
					"target_port":  sp.TargetPort.StrVal,
					"reason":       "named targetPort is not declared on any matching Pod container",
				})
			}
		}
		return mismatches
	}
	mismatches := []map[string]any{}
	for _, sp := range svcPorts {
		tp := sp.TargetPort
		if tp.Type == intstr.String && tp.StrVal != "" {
			if !declaredNames[tp.StrVal] {
				mismatches = append(mismatches, map[string]any{
					"service_port": sp.Port,
					"target_port":  tp.StrVal,
					"reason":       "named targetPort is not declared on any matching Pod container",
				})
			}
			continue
		}
		portNum := tp.IntVal
		if portNum == 0 {
			portNum = sp.Port
		}
		if !declaredNums[portNum] {
			mismatches = append(mismatches, map[string]any{
				"service_port": sp.Port,
				"target_port":  strconv.Itoa(int(portNum)),
				"reason":       "numeric targetPort is not declared on any matching Pod container",
			})
		}
	}
	return mismatches
}
