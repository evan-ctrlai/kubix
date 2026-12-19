package kube

import (
	"cmp"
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

func (a endpointAggregate) addReadiness(fields map[string]any) {
	fields["ready_endpoints"] = a.effectiveReady
	fields["raw_ready_true"] = a.rawReadyTrue
	fields["raw_ready_false"] = a.rawReadyFalse
	fields["raw_ready_unset"] = a.rawReadyUnset
	fields["duplicate_endpoints_deduplicated"] = a.duplicatesDeduplicated
	fields["conflicting_duplicate_endpoints"] = a.conflictingDuplicates
	fields["counting_unit"] = "address_type + address + port/protocol"
}

type namedPort struct {
	name     string
	protocol corev1.Protocol
}

type servicePodSample struct {
	matched, ready  int
	portNumbers     map[int32]bool
	portNames       map[namedPort]bool
	portsIncomplete bool
}

func (s *servicePodSample) observe(pod *corev1.Pod, projected core.Resource) {
	s.matched++
	if podConditionTrue(pod.Status.Conditions, corev1.PodReady) {
		s.ready++
	}
	if s.portsIncomplete || projected.Details["ports_truncated"] == true {
		s.portsIncomplete = true
		return
	}
	addPorts := func(ports []corev1.ContainerPort) {
		for _, port := range ports {
			s.portNumbers[port.ContainerPort] = true
			if port.Name != "" {
				s.portNames[namedPort{port.Name, cmp.Or(port.Protocol, corev1.ProtocolTCP)}] = true
			}
		}
	}
	for _, c := range pod.Spec.Containers {
		addPorts(c.Ports)
	}
	for _, c := range pod.Spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			addPorts(c.Ports)
		}
	}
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
	svcCit, retainedSvc := c.resourceWithStats(obs, svcRes, svcStats)
	c.objectEvents("Service events", actual, namespace, svc.UID)

	const pageLimit = 30
	// Read Service-filtered EndpointSlices.
	esSelectorMap := map[string]string{discoveryv1.LabelServiceName: svc.Name}
	esSelector := equalitySelectorString(esSelectorMap)
	esQuery := fmt.Sprintf("LIST endpointslices namespace=%s label_selector=%s limit=%d", namespace, redactedEqualitySelectorString(esSelectorMap), pageLimit)
	esList, esObs := captureRead(c, "Service EndpointSlices", "kubernetes/endpointslices", actual, esQuery, func(ctx context.Context) (*discoveryv1.EndpointSliceList, error) {
		return b.client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{LabelSelector: esSelector, Limit: pageLimit})
	})
	esCoverage := coverageUnavailable
	var esAgg endpointAggregate
	if esList != nil {
		n := min(len(esList.Items), pageLimit)
		matchedSlices := make([]*discoveryv1.EndpointSlice, 0, n)
		slices := make([]core.Resource, 0, n)
		for i := range n {
			item := &esList.Items[i]
			if item.Namespace != namespace || item.Labels[discoveryv1.LabelServiceName] != svc.Name {
				continue
			}
			matchedSlices = append(matchedSlices, item)
			r, st := endpointSliceResourceWithStats(item)
			c.addRedactStats(st)
			slices = append(slices, r)
		}
		esAgg = aggregateEndpointSlices(matchedSlices)
		truncated := esList.Continue != "" || len(esList.Items) > n
		if svc.Spec.Type == corev1.ServiceTypeExternalName && len(matchedSlices) == 0 && !truncated {
			esCoverage = coverageInapplicable
		} else if truncated {
			esCoverage = coverageSampled
		} else {
			esCoverage = coverageComplete
		}
		esObs.ResourceVersion = esList.ResourceVersion
		fields := map[string]any{"slice_count": len(slices), "endpoint_count": esAgg.totalDistinct, "coverage": esCoverage}
		esAgg.addReadiness(fields)
		retained := c.page(&esObs, "endpointslices", slices, len(slices), truncated, fields)
		if retained == nil {
			esCoverage = coverageUnavailable
		}
		for _, r := range retained {
			c.addResource(r)
		}
	}
	esCit := c.add(esObs)

	// Read selector-matched Pods (unless selectorless).
	pods := servicePodSample{
		portNumbers:     make(map[int32]bool),
		portNames:       make(map[namedPort]bool),
		portsIncomplete: retainedSvc.Details["ports"] == nil || retainedSvc.Details["ports_truncated"] == true,
	}
	podsCoverage := coverageUnavailable
	var podsCit core.EvidenceCitation
	if len(svc.Spec.Selector) == 0 {
		// Selectorless Services (ExternalName or manually managed EndpointSlices)
		// have no Pod selector; do not record an unavailable error gap.
		podsCoverage = coverageInapplicable
	} else {
		podSelector := equalitySelectorString(svc.Spec.Selector)
		podQuery := fmt.Sprintf("LIST pods namespace=%s label_selector=%s limit=%d", namespace, redactedEqualitySelectorString(svc.Spec.Selector), pageLimit)
		podList, podObs := captureRead(c, "Selector-matched Pods", "kubernetes/pods", actual, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
			return b.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: podSelector, Limit: pageLimit})
		})
		if podList != nil {
			n := min(len(podList.Items), pageLimit)
			podResources := make([]core.Resource, 0, n)
			for i := range n {
				item := &podList.Items[i]
				if item.Namespace != namespace {
					continue
				}
				r, st := podResourceWithStats(item)
				c.addRedactStats(st)
				pods.observe(item, r)
				podResources = append(podResources, r)
			}
			truncated := podList.Continue != "" || len(podList.Items) > n
			if truncated {
				podsCoverage = coverageSampled
			} else {
				podsCoverage = coverageComplete
			}
			podObs.ResourceVersion = podList.ResourceVersion
			retained := c.page(&podObs, "pods", podResources, pods.matched, truncated, map[string]any{
				"matched_count": pods.matched,
				"ready_count":   pods.ready,
				"coverage":      podsCoverage,
			})
			if retained == nil {
				podsCoverage = coverageUnavailable
			}
			if len(retained) < pods.matched {
				pods.portsIncomplete = true
			}
			for _, r := range retained {
				c.addResource(r)
			}
		}
		podsCit = c.add(podObs)
	}

	// Deterministic routing analysis computed strictly from captured state and coverage.
	sourceObs := map[string]string{
		"service":        svcCit.ObservationID,
		"endpointslices": esCit.ObservationID,
	}
	if podsCit.ObservationID != "" {
		sourceObs["pods"] = podsCit.ObservationID
	}
	analysis := analyzeServiceRouting(svc, pods, podsCoverage, esCoverage, esAgg, sourceObs)
	analysisObs := core.Observation{
		Title:  "Service routing analysis",
		Source: "kubix/routing-analysis",
		Ref:    actual,
		Query:  "Deterministic comparison of captured Service ports/selector, EndpointSlices, and Pods",
		State:  "captured",
		Format: "json",
	}
	if pods.matched > 0 && len(svc.Spec.Ports) > 0 {
		analysisObs.Notes = []string{"Port declarations cover regular containers and init containers with restartPolicy Always. Named targets require matching protocols. Numeric targets can accept traffic without a declared port."}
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

func analyzeServiceRouting(svc *corev1.Service, pods servicePodSample, podsCoverage, esCoverage string, esAgg endpointAggregate, sourceObs map[string]string) map[string]any {
	findings := []string{}
	portMismatches := []map[string]any{}
	podsCaptured := podsCoverage == coverageComplete || podsCoverage == coverageSampled
	esCaptured := esCoverage == coverageComplete || esCoverage == coverageSampled
	if len(svc.Spec.Selector) > 0 && podsCaptured {
		if pods.matched == 0 {
			if podsCoverage == coverageSampled {
				findings = append(findings, "No Pods matched the Service selector in the inspected bounded sample (additional pages exist)")
			} else {
				findings = append(findings, "No Pods matched the Service selector")
			}
		} else if pods.ready == 0 {
			if podsCoverage == coverageSampled {
				findings = append(findings, fmt.Sprintf("%d matching Pod(s) found in the inspected bounded sample, with 0 Ready (additional pages may exist)", pods.matched))
			} else {
				findings = append(findings, fmt.Sprintf("%d matching Pod(s) found, but 0 are Ready", pods.matched))
			}
		}
		if pods.portsIncomplete && len(svc.Spec.Ports) > 0 {
			findings = append(findings, "Target ports could not be checked because Service or Pod details were omitted")
		} else if pods.matched > 0 {
			portMismatches = pods.targetPortMismatches(svc.Spec.Ports, podsCoverage)
			for _, mm := range portMismatches {
				finding := fmt.Sprintf("Service port %v targets %v. %s", mm["service_port"], mm["target_port"], mm["reason"])
				if podsCoverage == coverageSampled {
					finding += " (unseen Pods outside this page may satisfy it)"
				}
				findings = append(findings, finding)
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
			(podsCoverage == coverageInapplicable || (podsCaptured && pods.ready > 0))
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
		result["matched_pods"] = pods.matched
		result["ready_pods"] = pods.ready
	}
	if esCaptured {
		result["total_endpoints"] = esAgg.totalDistinct
		esAgg.addReadiness(result)
	}
	return result
}

func (pods servicePodSample) targetPortMismatches(svcPorts []corev1.ServicePort, scope string) []map[string]any {
	scopeSuffix := "any eligible container in the matching Pods"
	if scope == coverageSampled {
		scopeSuffix = "any eligible container in the inspected bounded Pod sample"
	}
	mismatches := []map[string]any{}
	for _, sp := range svcPorts {
		tp := sp.TargetPort
		if tp.Type == intstr.String && tp.StrVal != "" {
			protocol := cmp.Or(sp.Protocol, corev1.ProtocolTCP)
			if !pods.portNames[namedPort{tp.StrVal, protocol}] {
				mismatches = append(mismatches, map[string]any{
					"service_port": sp.Port,
					"target_port":  redact.Text(tp.StrVal, 63),
					"scope":        scope,
					"reason":       fmt.Sprintf("The named targetPort is not declared for %s on %s", redact.Text(string(protocol), 63), scopeSuffix),
				})
			}
			continue
		}
		portNum := tp.IntVal
		if portNum == 0 {
			portNum = sp.Port
		}
		// A numeric listener need not declare containerPort.
		if len(pods.portNumbers) > 0 && !pods.portNumbers[portNum] {
			mismatches = append(mismatches, map[string]any{
				"service_port": sp.Port,
				"target_port":  strconv.Itoa(int(portNum)),
				"scope":        scope,
				"reason":       "The numeric targetPort is not declared on " + scopeSuffix,
			})
		}
	}
	return mismatches
}
