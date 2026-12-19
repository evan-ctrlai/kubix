package kube

import (
	"cmp"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

func timestamp(value metav1.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.Time.UTC().Format(time.RFC3339)
}

func resourceRef(kind string, meta metav1.ObjectMeta) core.ResourceRef {
	return core.ResourceRef{Kind: kind, Namespace: meta.Namespace, Name: meta.Name, UID: string(meta.UID)}
}

func finishWithStats(ref core.ResourceRef, status, summary string, details map[string]any) (core.Resource, redact.Stats) {
	cleanDetailsVal, total := redact.ValueWithStats(details, 2000)
	cleanDetails, _ := cleanDetailsVal.(map[string]any)
	// Status and summary are short display previews of projected details (except
	// Service.Spec.Type and Event.Type, which count once in their callers).
	// Scrub them via redact.Text so echoed detail fields are never double-counted.
	return core.Resource{
		Ref:     ref,
		Status:  redact.Text(status, 100),
		Summary: redact.Text(summary, 300),
		Details: cleanDetails,
	}, total
}

func finish(ref core.ResourceRef, status, summary string, details map[string]any) core.Resource {
	res, _ := finishWithStats(ref, status, summary, details)
	return res
}

func containerState(state corev1.ContainerState) map[string]any {
	result := map[string]any{}
	if value := state.Waiting; value != nil {
		result["waiting"] = map[string]any{"reason": value.Reason, "message": value.Message}
	}
	if value := state.Running; value != nil {
		result["running"] = map[string]any{"started_at": timestamp(value.StartedAt)}
	}
	if value := state.Terminated; value != nil {
		result["terminated"] = map[string]any{"reason": value.Reason, "message": value.Message,
			"exit_code": value.ExitCode, "signal": value.Signal,
			"started_at": timestamp(value.StartedAt), "finished_at": timestamp(value.FinishedAt)}
	}
	return result
}

func resourceQuantities(list corev1.ResourceList) map[string]any {
	result := map[string]any{}
	for name, value := range list {
		result[string(name)] = value.String()
	}
	return result
}

const (
	maxContainersPerGroup = 20
	maxContainerDetails   = 30
	maxProjectedPorts     = 20
)

type podContainers struct {
	core.ContainerTotals
	regular, init                                   map[string]*corev1.ContainerStatus
	waiting                                         string
	crash, oom, lastOOM, failedExit, portsTruncated bool
}

func containerDetailLimits(spec *corev1.PodSpec) (int, int) {
	regular := min(len(spec.Containers), maxContainersPerGroup, maxContainerDetails)
	return regular, min(len(spec.InitContainers), maxContainersPerGroup, maxContainerDetails-regular)
}

func inspectPodContainers(pod *corev1.Pod) podContainers {
	var result podContainers
	inspect := func(specs []corev1.Container, statuses []corev1.ContainerStatus, limit int, init bool) map[string]*corev1.ContainerStatus {
		byName := make(map[string]*corev1.ContainerStatus, len(statuses))
		for i := range statuses {
			byName[statuses[i].Name] = &statuses[i]
		}
		result.Expected += len(specs)
		for i, c := range specs {
			if len(c.Ports) > maxProjectedPorts || (i >= limit && len(c.Ports) > 0) {
				result.portsTruncated = true
			}
			state := byName[c.Name]
			if state == nil {
				continue
			}
			term := state.State.Terminated
			result.failedExit = result.failedExit || (term != nil && term.ExitCode != 0)
			if w := state.State.Waiting; w != nil {
				if result.waiting == "" {
					result.waiting = w.Reason
				}
				result.crash = result.crash || w.Reason == "CrashLoopBackOff"
			}
			result.oom = result.oom || (term != nil && term.Reason == "OOMKilled")
			last := state.LastTerminationState.Terminated
			result.lastOOM = result.lastOOM || (last != nil && last.Reason == "OOMKilled")
			// Keep diagnostics, but an invalid counter cannot offset real restarts.
			if state.RestartCount < 0 {
				continue
			}
			result.Reported++
			result.Restarts += int64(state.RestartCount)
			if init {
				if state.Ready || (term != nil && term.ExitCode == 0) {
					result.InitReadyOrCompleted++
				}
			} else if state.Ready {
				result.RegularReady++
			}
		}
		return byName
	}
	regular, init := containerDetailLimits(&pod.Spec)
	result.regular = inspect(pod.Spec.Containers, pod.Status.ContainerStatuses, regular, false)
	result.RegularExpected, result.RegularReported = result.Expected, result.Reported
	result.init = inspect(pod.Spec.InitContainers, pod.Status.InitContainerStatuses, init, true)
	return result
}

func containerDetails(spec corev1.PodSpec, status *podContainers) []any {
	regular, init := containerDetailLimits(&spec)
	result := make([]any, 0, regular+init)
	if status == nil {
		status = &podContainers{}
	}
	groups := []struct {
		kind   string
		specs  []corev1.Container
		states map[string]*corev1.ContainerStatus
	}{
		{"regular", spec.Containers[:regular], status.regular},
		{"init", spec.InitContainers[:init], status.init},
	}
	for _, group := range groups {
		for _, item := range group.specs {
			ports := []any{}
			for _, port := range item.Ports[:min(len(item.Ports), maxProjectedPorts)] {
				protocol := cmp.Or(port.Protocol, corev1.ProtocolTCP)
				ports = append(ports, map[string]any{"name": port.Name, "container_port": port.ContainerPort, "protocol": protocol})
			}
			entry := map[string]any{
				"name": item.Name, "kind": group.kind, "image": item.Image,
				"ports":              ports,
				"resources":          map[string]any{"requests": resourceQuantities(item.Resources.Requests), "limits": resourceQuantities(item.Resources.Limits)},
				"has_liveness_probe": item.LivenessProbe != nil, "has_readiness_probe": item.ReadinessProbe != nil,
				"has_startup_probe": item.StartupProbe != nil,
			}
			if group.kind == "init" && item.RestartPolicy != nil {
				entry["restart_policy"] = string(*item.RestartPolicy)
			}
			if state := group.states[item.Name]; state != nil {
				entry["ready"] = state.Ready
				if state.RestartCount >= 0 {
					entry["restart_count"] = state.RestartCount
				}
				entry["state"] = containerState(state.State)
				entry["last_state"] = containerState(state.LastTerminationState)
			}
			result = append(result, entry)
		}
	}
	return result
}

func podResource(pod *corev1.Pod) core.Resource {
	res, _ := podResourceWithStats(pod)
	return res
}

func podResourceWithStats(pod *corev1.Pod) (core.Resource, redact.Stats) {
	status := string(pod.Status.Phase)
	if status == "" {
		status = "Unknown"
	}
	if pod.Status.Reason != "" {
		status = pod.Status.Reason
	}
	containers := inspectPodContainers(pod)
	if containers.crash {
		status = "CrashLoopBackOff"
	} else if containers.waiting != "" {
		status = containers.waiting
	} else if containers.oom {
		status = "OOMKilled"
	}
	node := pod.Spec.NodeName
	if node == "" {
		node = "-"
	}
	regularTotal, regularReported, ready := containers.RegularExpected, containers.RegularReported, containers.RegularReady
	var readyPart string
	switch {
	case regularReported == regularTotal:
		readyPart = fmt.Sprintf("Ready %d/%d", ready, regularTotal)
	case regularReported == 0:
		readyPart = "Ready unknown"
	default:
		readyPart = fmt.Sprintf("Ready %d/%d reported (of %d)", ready, regularReported, regularTotal)
	}
	totals := map[string]any{
		"expected": containers.Expected, "reported": containers.Reported,
		"regular_expected": regularTotal, "regular_reported": regularReported, "regular_ready": ready,
		"init_ready_or_completed": containers.InitReadyOrCompleted,
	}
	restartsPart := "restarts unknown"
	if containers.Reported > 0 {
		totals["restarts"] = containers.Restarts
		restartsPart = fmt.Sprintf("restarts %d", containers.Restarts)
		if !containers.Complete() {
			restartsPart += fmt.Sprintf(" (partial: %d/%d reported)", containers.Reported, containers.Expected)
		}
	}
	summary := fmt.Sprintf("%s | %s | node %s", readyPart, restartsPart, node)
	if containers.lastOOM {
		summary += " | last exit OOMKilled"
	}
	conditions := []any{}
	for _, item := range pod.Status.Conditions[:min(len(pod.Status.Conditions), 20)] {
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	owners := []any{}
	for _, item := range pod.OwnerReferences[:min(len(pod.OwnerReferences), 10)] {
		owners = append(owners, map[string]any{"kind": item.Kind, "name": item.Name, "uid": string(item.UID),
			"controller": item.Controller != nil && *item.Controller})
	}
	labels, labelsTruncated := podLabels(pod.Labels)
	details := map[string]any{
		"created_at": timestamp(pod.CreationTimestamp), "generation": pod.Generation,
		"phase": string(pod.Status.Phase), "reason": pod.Status.Reason, "message": pod.Status.Message,
		"node_name": pod.Spec.NodeName, "restart_policy": string(pod.Spec.RestartPolicy),
		"labels": labels, "labels_truncated": labelsTruncated,
		"containers": containerDetails(pod.Spec, &containers), "container_status": totals, "conditions": conditions, "owners": owners,
	}
	if containers.portsTruncated {
		details["ports_truncated"] = true
	}
	if len(pod.Spec.ReadinessGates) > 0 {
		gates := make([]any, 0, min(len(pod.Spec.ReadinessGates), 20))
		for _, gate := range pod.Spec.ReadinessGates[:min(len(pod.Spec.ReadinessGates), 20)] {
			if gate.ConditionType != "" {
				gates = append(gates, string(gate.ConditionType))
			}
		}
		if len(gates) > 0 {
			details["readiness_gates"] = gates
		}
	}
	if pod.Spec.ServiceAccountName != "" {
		details["service_account"] = pod.Spec.ServiceAccountName
	}
	if pod.Spec.PriorityClassName != "" {
		details["priority_class"] = pod.Spec.PriorityClassName
	}
	if len(pod.Spec.NodeSelector) > 0 {
		ns := make(map[string]any, min(len(pod.Spec.NodeSelector), 20))
		keys := make([]string, 0, len(pod.Spec.NodeSelector))
		for k := range pod.Spec.NodeSelector {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys[:min(len(keys), 20)] {
			ns[k] = pod.Spec.NodeSelector[k]
		}
		details["node_selector"] = ns
	}
	if len(pod.Spec.Tolerations) > 0 {
		tols := make([]any, 0, min(len(pod.Spec.Tolerations), 20))
		for _, t := range pod.Spec.Tolerations[:min(len(pod.Spec.Tolerations), 20)] {
			tols = append(tols, map[string]any{
				"key": t.Key, "operator": string(t.Operator), "value": t.Value, "effect": string(t.Effect),
			})
		}
		details["tolerations"] = tols
	}
	if pvcs := podPVCRefs(pod.Spec.Volumes); len(pvcs) > 0 {
		details["pvc_refs"] = pvcs
	}
	if len(pod.Spec.ImagePullSecrets) > 0 {
		pullRefs := make([]any, 0, min(len(pod.Spec.ImagePullSecrets), 10))
		for _, ref := range pod.Spec.ImagePullSecrets[:min(len(pod.Spec.ImagePullSecrets), 10)] {
			if ref.Name != "" {
				pullRefs = append(pullRefs, ref.Name)
			}
		}
		if len(pullRefs) > 0 {
			details["image_pull_refs"] = pullRefs
		}
	}
	return finishWithStats(resourceRef("pods", pod.ObjectMeta), status, summary, details)
}

func podPVCRefs(volumes []corev1.Volume) []any {
	seen := map[string]bool{}
	refs := []any{}
	for _, v := range volumes {
		if v.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName == "" {
			continue
		}
		name := v.PersistentVolumeClaim.ClaimName
		if seen[name] {
			continue
		}
		seen[name] = true
		refs = append(refs, name)
		if len(refs) == 20 {
			break
		}
	}
	return refs
}

const maxPodLabels = 50

func podLabels(input map[string]string) (map[string]string, bool) {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	truncated := len(keys) > maxPodLabels
	keys = keys[:min(len(keys), maxPodLabels)]
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = input[key]
	}
	return labels, truncated
}

func workloadRolloutComplete(generation, observedGeneration int64, desired, current, updated, ready, available, unavailable int32) bool {
	if desired <= 0 ||
		observedGeneration < generation ||
		updated < desired ||
		ready < desired ||
		available < desired ||
		unavailable != 0 {
		return false
	}
	if current > updated || current > desired {
		return false
	}
	return true
}

func deploymentStatus(deployment *appsv1.Deployment) string {
	desired := int32(1)
	if deployment.Spec.Replicas != nil {
		desired = *deployment.Spec.Replicas
	}
	if desired == 0 {
		return "ScaledToZero"
	}
	status := "Progressing"
	progressingBlocked := false
	availableFalse := false
	for _, item := range deployment.Status.Conditions[:min(len(deployment.Status.Conditions), 20)] {
		if item.Type == appsv1.DeploymentProgressing {
			if item.Status == corev1.ConditionFalse {
				status = "Degraded"
				progressingBlocked = true
			} else if item.Status == corev1.ConditionUnknown {
				progressingBlocked = true
			}
		}
		if item.Type == appsv1.DeploymentAvailable && item.Status == corev1.ConditionFalse {
			availableFalse = true
		}
	}
	if !progressingBlocked && !availableFalse && workloadRolloutComplete(
		deployment.Generation,
		deployment.Status.ObservedGeneration,
		desired,
		deployment.Status.Replicas,
		deployment.Status.UpdatedReplicas,
		deployment.Status.ReadyReplicas,
		deployment.Status.AvailableReplicas,
		deployment.Status.UnavailableReplicas,
	) {
		status = "Available"
	}
	return status
}

func deploymentResource(deployment *appsv1.Deployment) core.Resource {
	res, _ := deploymentResourceWithStats(deployment)
	return res
}

func deploymentResourceWithStats(deployment *appsv1.Deployment) (core.Resource, redact.Stats) {
	desired := int32(1)
	if deployment.Spec.Replicas != nil {
		desired = *deployment.Spec.Replicas
	}
	status := deploymentStatus(deployment)
	conditions := []any{}
	for _, item := range deployment.Status.Conditions[:min(len(deployment.Status.Conditions), 20)] {
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	return finishWithStats(resourceRef("deployments", deployment.ObjectMeta), status,
		fmt.Sprintf("Ready %d/%d | updated %d", deployment.Status.ReadyReplicas, desired, deployment.Status.UpdatedReplicas),
		map[string]any{"created_at": timestamp(deployment.CreationTimestamp), "generation": deployment.Generation,
			"desired_replicas": desired, "replicas": deployment.Status.Replicas, "ready_replicas": deployment.Status.ReadyReplicas,
			"available_replicas": deployment.Status.AvailableReplicas, "updated_replicas": deployment.Status.UpdatedReplicas,
			"unavailable_replicas": deployment.Status.UnavailableReplicas,
			"observed_generation":  deployment.Status.ObservedGeneration, "conditions": conditions,
			"containers": containerDetails(deployment.Spec.Template.Spec, nil),
		})
}

// ReplicaSets are exposed for browsing a verified Pod owner relationship.
// Keep the representation as narrow as the other resource details: no env,
// commands, arbitrary annotations, or configuration values.
func replicaSetResource(replica *appsv1.ReplicaSet) core.Resource {
	res, _ := replicaSetResourceWithStats(replica)
	return res
}

func replicaSetResourceWithStats(replica *appsv1.ReplicaSet) (core.Resource, redact.Stats) {
	desired := int32(1)
	if replica.Spec.Replicas != nil {
		desired = *replica.Spec.Replicas
	}
	status := "Progressing"
	if desired == 0 {
		if replica.Status.ObservedGeneration >= replica.Generation && replica.Status.Replicas == 0 {
			status = "ScaledToZero"
		}
	} else if replica.Status.ObservedGeneration >= replica.Generation &&
		replica.Status.ReadyReplicas >= desired &&
		replica.Status.AvailableReplicas >= desired &&
		replica.Status.Replicas <= desired {
		status = "Ready"
	}
	owners := []any{}
	for _, owner := range replica.OwnerReferences[:min(len(replica.OwnerReferences), 10)] {
		owners = append(owners, map[string]any{"kind": owner.Kind, "name": owner.Name, "uid": string(owner.UID),
			"controller": owner.Controller != nil && *owner.Controller})
	}
	return finishWithStats(resourceRef("replicasets", replica.ObjectMeta), status,
		fmt.Sprintf("Ready %d/%d", replica.Status.ReadyReplicas, desired), map[string]any{
			"created_at": timestamp(replica.CreationTimestamp), "generation": replica.Generation,
			"observed_generation": replica.Status.ObservedGeneration,
			"desired_replicas":    desired, "ready_replicas": replica.Status.ReadyReplicas,
			"available_replicas": replica.Status.AvailableReplicas,
			"revision":           replica.Annotations["deployment.kubernetes.io/revision"],
			"owners":             owners, "containers": containerDetails(replica.Spec.Template.Spec, nil),
		})
}

func serviceResource(service *corev1.Service) core.Resource {
	res, _ := serviceResourceWithStats(service)
	return res
}

func serviceResourceWithStats(service *corev1.Service) (core.Resource, redact.Stats) {
	ports, portNames := []any{}, []string{}
	for _, item := range service.Spec.Ports[:min(len(service.Spec.Ports), maxProjectedPorts)] {
		protocol := string(cmp.Or(item.Protocol, corev1.ProtocolTCP))
		ports = append(ports, map[string]any{"name": item.Name, "port": item.Port, "target_port": item.TargetPort.String(),
			"protocol": protocol, "node_port": item.NodePort})
		portNames = append(portNames, fmt.Sprintf("%d/%s", item.Port, protocol))
	}
	selector := map[string]any{}
	for key, value := range service.Spec.Selector {
		selector[key] = value
	}
	status := string(service.Spec.Type)
	if status == "" {
		status = "ClusterIP"
	}
	cleanStatus, statusStats := redact.TextWithStats(status, 100)
	summary := service.Spec.ClusterIP + " | " + strings.Join(portNames, ", ")
	if service.Spec.Type == corev1.ServiceTypeExternalName {
		ext := service.Spec.ExternalName
		if ext == "" {
			ext = "(empty)"
		}
		summary = "externalName " + ext
		if len(portNames) > 0 {
			summary += " | " + strings.Join(portNames, ", ")
		}
	}
	res, stats := finishWithStats(resourceRef("services", service.ObjectMeta), cleanStatus,
		summary,
		map[string]any{"created_at": timestamp(service.CreationTimestamp), "cluster_ip": service.Spec.ClusterIP,
			"ports": ports, "selector": selector, "external_name": service.Spec.ExternalName})
	if len(ports) < len(service.Spec.Ports) {
		res.Details["ports_truncated"] = true
	}
	stats.Add(statusStats)
	return res, stats
}

func endpointSliceResource(slice *discoveryv1.EndpointSlice) core.Resource {
	res, _ := endpointSliceResourceWithStats(slice)
	return res
}

func endpointSliceResourceWithStats(slice *discoveryv1.EndpointSlice) (core.Resource, redact.Stats) {
	const maxEndpoints = 30
	ports := []any{}
	portNames := []string{}
	for _, item := range slice.Ports[:min(len(slice.Ports), maxProjectedPorts)] {
		protocol := corev1.ProtocolTCP
		if item.Protocol != nil && *item.Protocol != "" {
			protocol = *item.Protocol
		}
		var port any
		if item.Port != nil {
			port = *item.Port
			portNames = append(portNames, fmt.Sprintf("%d/%s", *item.Port, protocol))
		}
		var name, appProtocol any
		if item.Name != nil {
			name = *item.Name
		}
		if item.AppProtocol != nil {
			appProtocol = *item.AppProtocol
		}
		ports = append(ports, map[string]any{"name": name, "port": port, "protocol": protocol, "app_protocol": appProtocol})
	}

	readyCount, readyKnownCount, readyUnsetCount, effectiveReadyCount := 0, 0, 0, 0
	endpoints := []any{}
	for _, item := range slice.Endpoints[:min(len(slice.Endpoints), maxEndpoints)] {
		conditions := map[string]any{}
		if item.Conditions.Ready != nil {
			readyKnownCount++
			conditions["ready"] = *item.Conditions.Ready
			if *item.Conditions.Ready {
				readyCount++
				effectiveReadyCount++
			}
		} else {
			readyUnsetCount++
			effectiveReadyCount++
		}
		if item.Conditions.Serving != nil {
			conditions["serving"] = *item.Conditions.Serving
		}
		if item.Conditions.Terminating != nil {
			conditions["terminating"] = *item.Conditions.Terminating
		}
		var targetRef any
		if item.TargetRef != nil {
			targetRef = map[string]any{"kind": item.TargetRef.Kind, "name": item.TargetRef.Name,
				"namespace": item.TargetRef.Namespace, "uid": string(item.TargetRef.UID)}
		}
		endpoints = append(endpoints, map[string]any{"address_count": min(len(item.Addresses), 20),
			"conditions": conditions, "target_ref": targetRef})
	}
	serviceName := slice.Labels[discoveryv1.LabelServiceName]
	if serviceName == "" {
		serviceName = "unknown"
	}
	observedEndpoints := min(len(slice.Endpoints), maxEndpoints)
	summary := fmt.Sprintf("Service %s | endpoints %d | ready %d/%d known in sample of %d | ports %s", serviceName,
		len(slice.Endpoints), readyCount, readyKnownCount, observedEndpoints, strings.Join(portNames, ", "))
	res, stats := finishWithStats(resourceRef("endpointslices", slice.ObjectMeta), "Observed", summary, map[string]any{
		"service_name": slice.Labels[discoveryv1.LabelServiceName], "address_type": slice.AddressType,
		"ports": ports, "endpoints": endpoints, "endpoint_count": len(slice.Endpoints),
		"ready_count_sampled": readyCount, "ready_condition_count_sampled": readyKnownCount,
		"ready_unset_count_sampled":     readyUnsetCount,
		"effective_ready_count_sampled": effectiveReadyCount,
		"sampled_endpoint_count":        observedEndpoints,
		"endpoints_truncated":           len(slice.Endpoints) > maxEndpoints,
		"created_at":                    timestamp(slice.CreationTimestamp),
	})
	if len(ports) < len(slice.Ports) {
		res.Details["ports_truncated"] = true
	}
	return res, stats
}

func eventResource(event *corev1.Event) core.Resource {
	res, _ := eventResourceWithStats(event)
	return res
}

func eventResourceWithStats(event *corev1.Event) (core.Resource, redact.Stats) {
	status := event.Type
	if status == "" {
		status = "Unknown"
	}
	cleanStatus, statusStats := redact.TextWithStats(status, 100)
	res, stats := finishWithStats(resourceRef("events", event.ObjectMeta), cleanStatus, event.Reason+": "+event.Message,
		map[string]any{"created_at": timestamp(event.CreationTimestamp), "reason": event.Reason, "message": event.Message,
			"count": event.Count, "first_timestamp": timestamp(event.FirstTimestamp), "last_timestamp": timestamp(event.LastTimestamp),
			"event_time": timestamp(metav1.NewTime(event.EventTime.Time)),
			"involved_object": map[string]any{"kind": event.InvolvedObject.Kind, "name": event.InvolvedObject.Name,
				"namespace": event.InvolvedObject.Namespace, "uid": string(event.InvolvedObject.UID)}})
	stats.Add(statusStats)
	return res, stats
}

func nodeResource(node *corev1.Node) core.Resource {
	res, _ := nodeResourceWithStats(node)
	return res
}

func nodeResourceWithStats(node *corev1.Node) (core.Resource, redact.Stats) {
	status, conditions := "NotReady", []any{}
	for _, item := range node.Status.Conditions[:min(len(node.Status.Conditions), 20)] {
		if item.Type == corev1.NodeReady && item.Status == corev1.ConditionTrue {
			status = "Ready"
		}
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	capacity, allocatable := map[string]any{}, map[string]any{}
	for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory, corev1.ResourcePods} {
		if value, ok := node.Status.Capacity[name]; ok {
			capacity[string(name)] = value.String()
		}
		if value, ok := node.Status.Allocatable[name]; ok {
			allocatable[string(name)] = value.String()
		}
	}
	summary := fmt.Sprintf("CPU %v | memory %v", capacity["cpu"], capacity["memory"])
	if node.Spec.Unschedulable {
		summary += " | scheduling disabled"
	}
	taints := []any{}
	for _, item := range node.Spec.Taints[:min(len(node.Spec.Taints), 20)] {
		taints = append(taints, map[string]any{"key": item.Key, "value": item.Value, "effect": string(item.Effect)})
	}
	ref := resourceRef("nodes", node.ObjectMeta)
	ref.Namespace = ""
	return finishWithStats(ref, status, summary, map[string]any{"created_at": timestamp(node.CreationTimestamp),
		"conditions": conditions, "unschedulable": node.Spec.Unschedulable, "capacity": capacity,
		"allocatable": allocatable, "taints": taints, "kubelet_version": node.Status.NodeInfo.KubeletVersion})
}

func statefulSetResource(sts *appsv1.StatefulSet) core.Resource {
	res, _ := statefulSetResourceWithStats(sts)
	return res
}

func statefulSetResourceWithStats(sts *appsv1.StatefulSet) (core.Resource, redact.Stats) {
	desired := int32(1)
	if sts.Spec.Replicas != nil {
		desired = *sts.Spec.Replicas
	}
	revisionMatches := sts.Status.CurrentRevision == "" || sts.Status.UpdateRevision == "" || sts.Status.CurrentRevision == sts.Status.UpdateRevision
	status := "Progressing"
	if desired == 0 {
		status = "ScaledToZero"
	} else if revisionMatches && workloadRolloutComplete(
		sts.Generation,
		sts.Status.ObservedGeneration,
		desired,
		sts.Status.Replicas,
		sts.Status.UpdatedReplicas,
		sts.Status.ReadyReplicas,
		sts.Status.AvailableReplicas,
		0,
	) {
		status = "Ready"
	}
	conditions := []any{}
	for _, item := range sts.Status.Conditions[:min(len(sts.Status.Conditions), 20)] {
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	vcts := []any{}
	for _, claim := range sts.Spec.VolumeClaimTemplates[:min(len(sts.Spec.VolumeClaimTemplates), 10)] {
		vcts = append(vcts, claim.Name)
	}
	details := map[string]any{
		"created_at": timestamp(sts.CreationTimestamp), "generation": sts.Generation,
		"observed_generation": sts.Status.ObservedGeneration,
		"desired_replicas":    desired, "replicas": sts.Status.Replicas, "ready_replicas": sts.Status.ReadyReplicas,
		"available_replicas": sts.Status.AvailableReplicas,
		"current_replicas":   sts.Status.CurrentReplicas, "updated_replicas": sts.Status.UpdatedReplicas,
		"service_name": sts.Spec.ServiceName, "update_strategy": string(sts.Spec.UpdateStrategy.Type),
		"conditions": conditions, "containers": containerDetails(sts.Spec.Template.Spec, nil),
	}
	if sts.Spec.MinReadySeconds > 0 {
		details["min_ready_seconds"] = sts.Spec.MinReadySeconds
	}
	if len(vcts) > 0 {
		details["volume_claim_templates"] = vcts
	}
	return finishWithStats(resourceRef("statefulsets", sts.ObjectMeta), status,
		fmt.Sprintf("Ready %d/%d | updated %d", sts.Status.ReadyReplicas, desired, sts.Status.UpdatedReplicas), details)
}

func daemonSetResource(ds *appsv1.DaemonSet) core.Resource {
	res, _ := daemonSetResourceWithStats(ds)
	return res
}

func daemonSetResourceWithStats(ds *appsv1.DaemonSet) (core.Resource, redact.Stats) {
	desired := ds.Status.DesiredNumberScheduled
	ready := ds.Status.NumberReady
	available := ds.Status.NumberAvailable
	status := "Progressing"
	if ds.Status.ObservedGeneration >= ds.Generation {
		if desired == 0 && ds.Status.NumberMisscheduled == 0 {
			status = "ScaledToZero"
		} else if desired > 0 && ds.Status.NumberMisscheduled == 0 && workloadRolloutComplete(
			ds.Generation,
			ds.Status.ObservedGeneration,
			desired,
			ds.Status.CurrentNumberScheduled,
			ds.Status.UpdatedNumberScheduled,
			ready,
			available,
			ds.Status.NumberUnavailable,
		) {
			status = "Ready"
		} else if ds.Status.NumberUnavailable > 0 {
			status = "Degraded"
		}
	} else if ds.Status.NumberUnavailable > 0 {
		status = "Degraded"
	}
	conditions := []any{}
	for _, item := range ds.Status.Conditions[:min(len(ds.Status.Conditions), 20)] {
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	return finishWithStats(resourceRef("daemonsets", ds.ObjectMeta), status,
		fmt.Sprintf("Ready %d/%d | unavailable %d", ready, desired, ds.Status.NumberUnavailable),
		map[string]any{
			"created_at": timestamp(ds.CreationTimestamp), "generation": ds.Generation,
			"observed_generation": ds.Status.ObservedGeneration,
			"desired_replicas":    desired, "ready_replicas": ready, "available": available,
			"current_scheduled": ds.Status.CurrentNumberScheduled, "updated_scheduled": ds.Status.UpdatedNumberScheduled,
			"misscheduled": ds.Status.NumberMisscheduled, "unavailable": ds.Status.NumberUnavailable,
			"conditions": conditions, "containers": containerDetails(ds.Spec.Template.Spec, nil),
		})
}

func jobResource(job *batchv1.Job) core.Resource {
	res, _ := jobResourceWithStats(job)
	return res
}

func jobResourceWithStats(job *batchv1.Job) (core.Resource, redact.Stats) {
	completions := int32(1)
	if job.Spec.Completions != nil {
		completions = *job.Spec.Completions
	}
	status := ""
	conditions := []any{}
	for _, item := range job.Status.Conditions[:min(len(job.Status.Conditions), 20)] {
		if item.Type == batchv1.JobComplete && item.Status == corev1.ConditionTrue {
			status = "Complete"
		}
		if item.Type == batchv1.JobFailed && item.Status == corev1.ConditionTrue {
			status = "Failed"
		}
		conditions = append(conditions, map[string]any{"type": string(item.Type), "status": string(item.Status),
			"reason": item.Reason, "message": item.Message, "last_transition_time": timestamp(item.LastTransitionTime)})
	}
	if status == "" {
		if job.Spec.Suspend != nil && *job.Spec.Suspend {
			status = "Suspended"
		} else if job.Status.Active > 0 {
			status = "Running"
		} else {
			status = "Progressing"
		}
	}
	owners := []any{}
	for _, owner := range job.OwnerReferences[:min(len(job.OwnerReferences), 10)] {
		owners = append(owners, map[string]any{"kind": owner.Kind, "name": owner.Name, "uid": string(owner.UID),
			"controller": owner.Controller != nil && *owner.Controller})
	}
	details := map[string]any{
		"created_at": timestamp(job.CreationTimestamp), "completions": completions,
		"active": job.Status.Active, "succeeded": job.Status.Succeeded, "failed": job.Status.Failed,
		"conditions": conditions, "owners": owners,
		"containers": containerDetails(job.Spec.Template.Spec, nil),
	}
	if job.Spec.BackoffLimit != nil {
		details["backoff_limit"] = *job.Spec.BackoffLimit
	}
	return finishWithStats(resourceRef("jobs", job.ObjectMeta), status,
		fmt.Sprintf("Succeeded %d/%d | active %d | failed %d", job.Status.Succeeded, completions, job.Status.Active, job.Status.Failed), details)
}

func cronJobResource(cj *batchv1.CronJob) core.Resource {
	res, _ := cronJobResourceWithStats(cj)
	return res
}

func cronJobResourceWithStats(cj *batchv1.CronJob) (core.Resource, redact.Stats) {
	status := "Active"
	if cj.Spec.Suspend != nil && *cj.Spec.Suspend {
		status = "Suspended"
	}
	details := map[string]any{
		"created_at": timestamp(cj.CreationTimestamp), "schedule": cj.Spec.Schedule,
		"concurrency_policy": string(cj.Spec.ConcurrencyPolicy),
		"active_jobs":        len(cj.Status.Active),
	}
	if cj.Status.LastScheduleTime != nil {
		details["last_schedule_time"] = timestamp(*cj.Status.LastScheduleTime)
	}
	if cj.Status.LastSuccessfulTime != nil {
		details["last_successful_time"] = timestamp(*cj.Status.LastSuccessfulTime)
	}
	return finishWithStats(resourceRef("cronjobs", cj.ObjectMeta), status,
		fmt.Sprintf("Schedule %s | active %d", cj.Spec.Schedule, len(cj.Status.Active)), details)
}

func pvcResource(pvc *corev1.PersistentVolumeClaim) core.Resource {
	res, _ := pvcResourceWithStats(pvc)
	return res
}

func pvcResourceWithStats(pvc *corev1.PersistentVolumeClaim) (core.Resource, redact.Stats) {
	status := string(pvc.Status.Phase)
	if status == "" {
		status = "Unknown"
	}
	storageClass := ""
	if pvc.Spec.StorageClassName != nil {
		storageClass = *pvc.Spec.StorageClassName
	}
	requested := ""
	if q, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; ok {
		requested = q.String()
	}
	capacity := ""
	if q, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok {
		capacity = q.String()
	}
	accessModes := make([]any, 0, len(pvc.Spec.AccessModes))
	for _, m := range pvc.Spec.AccessModes {
		accessModes = append(accessModes, string(m))
	}
	summary := fmt.Sprintf("Phase %s | requested %s", status, requested)
	if storageClass != "" {
		summary += " | class " + storageClass
	}
	return finishWithStats(resourceRef("persistentvolumeclaims", pvc.ObjectMeta), status, summary, map[string]any{
		"created_at": timestamp(pvc.CreationTimestamp), "phase": status,
		"volume_name": pvc.Spec.VolumeName, "storage_class": storageClass,
		"requested_storage": requested, "capacity": capacity, "access_modes": accessModes,
	})
}

func resourceQuotaResource(quota *corev1.ResourceQuota) core.Resource {
	res, _ := resourceQuotaResourceWithStats(quota)
	return res
}

func resourceQuotaResourceWithStats(quota *corev1.ResourceQuota) (core.Resource, redact.Stats) {
	hard := resourceQuantities(quota.Status.Hard)
	used := resourceQuantities(quota.Status.Used)
	return finishWithStats(resourceRef("resourcequotas", quota.ObjectMeta), "Observed",
		fmt.Sprintf("%d quota keys", len(hard)),
		map[string]any{"created_at": timestamp(quota.CreationTimestamp), "hard": hard, "used": used})
}
