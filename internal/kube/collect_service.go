package kube

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

const (
	coverageComplete     = "complete"
	coverageSampled      = "sampled"
	coverageUnavailable  = "unavailable"
	coverageInapplicable = "inapplicable"
)

type endpointIdentityKey struct {
	addressType string
	address     string
	hasPort     bool
	port        int32
	portName    string
	protocol    string
}

type endpointStateSummary struct {
	seenTrue    bool
	seenFalse   bool
	seenUnset   bool
	occurrences int
}

type endpointAggregate struct {
	totalDistinct          int
	effectiveReady         int
	rawReadyTrue           int
	rawReadyFalse          int
	rawReadyUnset          int
	duplicatesDeduplicated int
	conflictingDuplicates  int
}

func aggregateEndpointSlices(slices []*discoveryv1.EndpointSlice) endpointAggregate {
	seen := map[endpointIdentityKey]*endpointStateSummary{}
	for _, slice := range slices {
		addrType := string(slice.AddressType)
		type portTuple struct {
			hasPort  bool
			port     int32
			portName string
			protocol string
		}
		var ports []portTuple
		if len(slice.Ports) == 0 {
			ports = []portTuple{{}}
		} else {
			ports = make([]portTuple, 0, len(slice.Ports))
			for _, p := range slice.Ports {
				proto := string(corev1.ProtocolTCP)
				if p.Protocol != nil && *p.Protocol != "" {
					proto = string(*p.Protocol)
				}
				pt := portTuple{protocol: proto}
				if p.Port != nil {
					pt.hasPort = true
					pt.port = *p.Port
				} else if p.Name != nil {
					pt.portName = *p.Name
				}
				ports = append(ports, pt)
			}
		}
		for _, ep := range slice.Endpoints {
			for _, addr := range ep.Addresses {
				for _, pt := range ports {
					key := endpointIdentityKey{
						addressType: addrType,
						address:     addr,
						hasPort:     pt.hasPort,
						port:        pt.port,
						portName:    pt.portName,
						protocol:    pt.protocol,
					}
					entry := seen[key]
					if entry == nil {
						entry = &endpointStateSummary{}
						seen[key] = entry
					}
					entry.occurrences++
					switch {
					case ep.Conditions.Ready == nil:
						entry.seenUnset = true
					case *ep.Conditions.Ready:
						entry.seenTrue = true
					default:
						entry.seenFalse = true
					}
				}
			}
		}
	}
	var agg endpointAggregate
	agg.totalDistinct = len(seen)
	for _, entry := range seen {
		if entry.occurrences > 1 {
			agg.duplicatesDeduplicated += entry.occurrences - 1
		}
		effReadySeen := entry.seenTrue || entry.seenUnset
		if entry.seenFalse && effReadySeen {
			agg.conflictingDuplicates++
			continue
		}
		if entry.seenFalse {
			agg.rawReadyFalse++
			continue
		}
		// Unset ready condition is treated as effectively ready per Kubernetes EndpointSlice v1,
		// while keeping raw unset distinct from explicit ready=true.
		agg.effectiveReady++
		if entry.seenTrue {
			agg.rawReadyTrue++
		} else if entry.seenUnset {
			agg.rawReadyUnset++
		}
	}
	return agg
}

func (b *Backend) collectService(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "service", target.Namespace, target, serviceMaxReads, onEvent)
	defer cancel()
	defer c.finish()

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
	c.limit("Service routing inspection examines captured Service spec, EndpointSlices, and selector-matched Pods; it does not send live network traffic or prove end-to-end connectivity")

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
	svcRes, svcStats := serviceResourceWithStats(svc)
	svcCit := c.resourceWithStats(obs, svcRes, svcStats)
	c.objectEvents("Service events", actual, namespace, svc.UID)

	// Read Service-filtered EndpointSlices.
	esSelectorMap := map[string]string{discoveryv1.LabelServiceName: svc.Name}
	esSelector := equalitySelectorString(esSelectorMap)
	esQuery := fmt.Sprintf("LIST endpointslices namespace=%s label_selector=%s limit=30", namespace, redactedEqualitySelectorString(esSelectorMap))
	esList, esObs := captureRead(c, "Service EndpointSlices", "kubernetes/endpointslices", actual, esQuery, func(ctx context.Context) (*discoveryv1.EndpointSliceList, error) {
		return b.client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{LabelSelector: esSelector, Limit: 30})
	})
	esCoverage := coverageUnavailable
	var esAgg endpointAggregate
	var esCit core.EvidenceCitation
	if esList == nil {
		esCit = c.add(esObs)
	} else {
		matchedSlices := make([]*discoveryv1.EndpointSlice, 0, len(esList.Items))
		slices := make([]core.Resource, 0, len(esList.Items))
		for i := range esList.Items {
			item := &esList.Items[i]
			if item.Namespace != namespace || item.Labels[discoveryv1.LabelServiceName] != svc.Name {
				continue
			}
			matchedSlices = append(matchedSlices, item)
			r, st := endpointSliceResourceWithStats(item)
			c.addRedactStats(st)
			slices = append(slices, r)
			c.addResource(r)
		}
		esAgg = aggregateEndpointSlices(matchedSlices)
		truncated := esList.Continue != "" || len(esList.Items) >= 30
		if svc.Spec.Type == corev1.ServiceTypeExternalName && len(matchedSlices) == 0 && !truncated {
			esCoverage = coverageInapplicable
		} else if truncated {
			esCoverage = coverageSampled
			c.limit("EndpointSlices list was bounded; additional slices may exist")
		} else {
			esCoverage = coverageComplete
		}
		esObs.State, esObs.ResourceVersion = "sampled", esList.ResourceVersion
		esObs.Payload = c.json(map[string]any{
			"endpointslices":                   slices,
			"slice_count":                      len(slices),
			"endpoint_count":                   esAgg.totalDistinct,
			"ready_endpoints":                  esAgg.effectiveReady,
			"raw_ready_true":                   esAgg.rawReadyTrue,
			"raw_ready_false":                  esAgg.rawReadyFalse,
			"raw_ready_unset":                  esAgg.rawReadyUnset,
			"duplicate_endpoints_deduplicated": esAgg.duplicatesDeduplicated,
			"conflicting_duplicate_endpoints":  esAgg.conflictingDuplicates,
			"counting_unit":                    "address_type + address + port/protocol",
			"coverage":                         esCoverage,
			"truncated":                        truncated,
		}, &esObs)
		esCit = c.add(esObs)
	}

	// Read selector-matched Pods (unless selectorless).
	var matchedPods []corev1.Pod
	podsCoverage := coverageUnavailable
	var podsCit core.EvidenceCitation
	if len(svc.Spec.Selector) == 0 {
		// Selectorless Services (ExternalName or manually managed EndpointSlices)
		// have no Pod selector; do not record an unavailable error gap.
		podsCoverage = coverageInapplicable
	} else {
		podSelector := equalitySelectorString(svc.Spec.Selector)
		podQuery := fmt.Sprintf("LIST pods namespace=%s label_selector=%s limit=30", namespace, redactedEqualitySelectorString(svc.Spec.Selector))
		podList, podObs := captureRead(c, "Selector-matched Pods", "kubernetes/pods", actual, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
			return b.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: podSelector, Limit: 30})
		})
		if podList == nil {
			podsCit = c.add(podObs)
		} else {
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
				r, st := podResourceWithStats(item)
				c.addRedactStats(st)
				podResources = append(podResources, r)
				c.addResource(r)
			}
			truncated := podList.Continue != "" || len(podList.Items) >= 30
			if truncated {
				podsCoverage = coverageSampled
				c.limit("Selector-matched Pods page was bounded; additional matching pods may exist")
			} else {
				podsCoverage = coverageComplete
			}
			podObs.State, podObs.ResourceVersion = "sampled", podList.ResourceVersion
			podObs.Payload = c.json(map[string]any{
				"pods":          podResources,
				"matched_count": len(matchedPods),
				"ready_count":   readyPods,
				"coverage":      podsCoverage,
				"truncated":     truncated,
			}, &podObs)
			podsCit = c.add(podObs)
		}
	}

	// Deterministic routing analysis computed strictly from captured state and coverage.
	sourceObs := map[string]string{
		"service":        svcCit.ObservationID,
		"endpointslices": esCit.ObservationID,
	}
	if podsCit.ObservationID != "" {
		sourceObs["pods"] = podsCit.ObservationID
	}
	analysis := analyzeServiceRouting(svc, matchedPods, podsCoverage, esCoverage, esAgg, sourceObs)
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
		if final.ResourceVersion != svc.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "Service state changed during collection; the initial snapshot remains preserved")
		}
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

func analyzeServiceRouting(svc *corev1.Service, pods []corev1.Pod, podsCoverage, esCoverage string, esAgg endpointAggregate, sourceObs map[string]string) map[string]any {
	findings := []string{}
	portMismatches := []map[string]any{}
	podsCaptured := podsCoverage == coverageComplete || podsCoverage == coverageSampled
	esCaptured := esCoverage == coverageComplete || esCoverage == coverageSampled
	readyPods := 0
	for i := range pods {
		if podReady(&pods[i]) {
			readyPods++
		}
	}

	if len(svc.Spec.Selector) > 0 && podsCaptured {
		if len(pods) == 0 {
			if podsCoverage == coverageSampled {
				findings = append(findings, "No Pods matched the Service selector in the inspected bounded sample (additional pages exist)")
			} else {
				findings = append(findings, "No Pods matched the Service selector")
			}
		} else if readyPods == 0 {
			if podsCoverage == coverageSampled {
				findings = append(findings, fmt.Sprintf("%d matching Pod(s) found in the inspected bounded sample, with 0 Ready (additional pages may exist)", len(pods)))
			} else {
				findings = append(findings, fmt.Sprintf("%d matching Pod(s) found, but 0 are Ready", len(pods)))
			}
		}
		if len(pods) > 0 {
			portMismatches = findTargetPortMismatches(svc.Spec.Ports, pods, podsCoverage)
			for _, mm := range portMismatches {
				if podsCoverage == coverageSampled {
					findings = append(findings, fmt.Sprintf("Service port %v targets %v, which was not declared on any container in the inspected bounded Pod sample (unseen Pods outside this page may satisfy it)", mm["service_port"], mm["target_port"]))
				} else {
					findings = append(findings, fmt.Sprintf("Service port %v targets %v, which is not declared on any matching Pod container", mm["service_port"], mm["target_port"]))
				}
			}
		}
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName && strings.TrimSpace(svc.Spec.ExternalName) == "" {
		findings = append(findings, "ExternalName Service has an empty spec.externalName target")
	}
	if esCaptured {
		if esAgg.conflictingDuplicates > 0 {
			findings = append(findings, fmt.Sprintf("Conflicting duplicate EndpointSlice readiness state observed for %d distinct endpoint(s); readiness is uncertain and treated conservatively as not confirmed ready", esAgg.conflictingDuplicates))
		}
		if esAgg.totalDistinct == 0 {
			if esCoverage == coverageSampled {
				findings = append(findings, "Inspected EndpointSlices sample contains 0 endpoints for this Service (additional slices may exist)")
			} else {
				findings = append(findings, "EndpointSlices contain 0 endpoints for this Service")
			}
		} else if esAgg.effectiveReady == 0 {
			if esCoverage == coverageSampled {
				findings = append(findings, fmt.Sprintf("Inspected EndpointSlices sample lists %d distinct endpoint(s), with 0 confirmed effectively Ready (additional slices may exist)", esAgg.totalDistinct))
			} else {
				findings = append(findings, fmt.Sprintf("EndpointSlices list %d distinct endpoint(s), but 0 are confirmed effectively Ready", esAgg.totalDistinct))
			}
		}
	}

	healthy := false
	if svc.Spec.Type == corev1.ServiceTypeExternalName && esCoverage == coverageInapplicable {
		healthy = len(findings) == 0 && strings.TrimSpace(svc.Spec.ExternalName) != ""
	} else {
		healthy = len(findings) == 0 &&
			esCaptured &&
			esAgg.effectiveReady > 0 &&
			esAgg.conflictingDuplicates == 0 &&
			(podsCoverage == coverageInapplicable || (podsCaptured && readyPods > 0))
	}

	result := map[string]any{
		"healthy":                 healthy,
		"endpointslices_coverage": esCoverage,
		"pods_coverage":           podsCoverage,
		"source_observations":     sourceObs,
		"port_mismatches":         portMismatches,
		"findings":                findings,
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		result["service_type"] = string(svc.Spec.Type)
		result["external_name"] = redact.Text(svc.Spec.ExternalName, 253)
	}
	if podsCaptured {
		result["matched_pods"] = len(pods)
		result["ready_pods"] = readyPods
	}
	if esCaptured {
		result["total_endpoints"] = esAgg.totalDistinct
		result["ready_endpoints"] = esAgg.effectiveReady
		result["raw_ready_true"] = esAgg.rawReadyTrue
		result["raw_ready_false"] = esAgg.rawReadyFalse
		result["raw_ready_unset"] = esAgg.rawReadyUnset
		result["duplicate_endpoints_deduplicated"] = esAgg.duplicatesDeduplicated
		result["conflicting_duplicate_endpoints"] = esAgg.conflictingDuplicates
		result["counting_unit"] = "address_type + address + port/protocol"
	}
	return result
}

func findTargetPortMismatches(svcPorts []corev1.ServicePort, pods []corev1.Pod, scope string) []map[string]any {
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
	scopeSuffix := "any matching Pod container"
	if scope == coverageSampled {
		scopeSuffix = "any container in the inspected bounded Pod sample"
	}
	if !anyDeclared {
		// Containers may listen on ports without declaring containerPort in the Pod spec;
		// only flag numeric/named mismatches when containers declare ports, or always flag
		// named targetPorts that no inspected container declares.
		mismatches := []map[string]any{}
		for _, sp := range svcPorts {
			if sp.TargetPort.Type == intstr.String && sp.TargetPort.StrVal != "" {
				mismatches = append(mismatches, map[string]any{
					"service_port": sp.Port,
					"target_port":  sp.TargetPort.StrVal,
					"scope":        scope,
					"reason":       "named targetPort is not declared on " + scopeSuffix,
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
					"scope":        scope,
					"reason":       "named targetPort is not declared on " + scopeSuffix,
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
				"scope":        scope,
				"reason":       "numeric targetPort is not declared on " + scopeSuffix,
			})
		}
	}
	return mismatches
}
