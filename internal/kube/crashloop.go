package kube

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

// CollectCrashLoop creates an immutable evidence case using a fixed read plan.
// The usual Pod -> ReplicaSet -> Deployment path requires seven API operations:
// three snapshots, two log samples, one UID-filtered event page, and a final pod
// identity check. Every read has a ten-second child deadline; the whole capture
// has a sixty-second deadline and obeys any shorter caller deadline.
func (b *Backend) CollectCrashLoop(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) *core.Investigation {
	return b.collectPod(ctx, target, container, onEvent, "crashloop", crashLoopMaxReads)
}

func (b *Backend) collectPod(ctx context.Context, target core.ResourceRef, container string, onEvent func(string), invKind string, maxReads int) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, invKind, target.Namespace, target, maxReads, onEvent)
	defer cancel()
	defer c.finish()

	if target.Kind != "pods" {
		c.gap("Target pod", "kubernetes/pods", target, "", "Pod investigations require a selected pod")
		return c.caseData
	}
	namespace, err := b.scope("pods", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 ||
		(container != "" && len(validation.IsDNS1123Label(container)) != 0) {
		message := "A valid pod name, namespace, and optional container are required"
		if err != nil {
			message = err.Error()
		}
		c.gap("Target pod", "kubernetes/pods", target, "", message)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Only current sanitized workload state, a bounded event page, and sampled logs are collected; no deployment history or metrics are available")

	query := fmt.Sprintf("GET pod namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	pod, observation := captureRead(c, "Pod snapshot", "kubernetes/pods", target, query, func(ctx context.Context) (*corev1.Pod, error) {
		return b.client.CoreV1().Pods(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if pod == nil {
		c.add(observation)
		c.limit("Owner, log, and event reads were skipped because the target pod identity could not be established")
		return c.caseData
	}
	actual := resourceRef("pods", pod.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(observation, target.UID, actual.UID, "Selected pod identity changed; refresh the resource list before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	observation.Ref, observation.ResourceVersion = actual, pod.ResourceVersion
	res, stats := podResourceWithStats(pod)
	c.resourceWithStats(observation, res, stats)
	c.owners(pod.ObjectMeta, actual, true)

	selected, selectionNote := failingContainer(pod, container)
	skipLogs := selected != "" && container == "" && containerNeverStarted(pod, selected)
	var pending []core.Observation
	if selected == "" {
		c.gap("Container selection", "kubernetes/pods", actual, "Choose a failing container", selectionNote)
	} else if skipLogs {
		c.limit("Container " + selected + " has not started (image pull or container creation blocked); log reads were skipped")
	} else {
		for _, previous := range []bool{true, false} {
			mode := "Current"
			if previous {
				mode = "Previous"
			}
			logQuery := fmt.Sprintf("GET pod/log namespace=%s name=%s uid=%s container=%s previous=%t tail_lines=100 limit_bytes=16000 since_seconds=900 timestamps=true follow=false", namespace, pod.Name, pod.UID, selected, previous)
			logs, logObservation := captureRead(c, mode+" logs · "+selected, "kubernetes/pods/log", actual, logQuery, func(ctx context.Context) ([]byte, error) {
				tail, bytesLimit, since := int64(100), int64(logBytes), int64(900)
				stream, err := b.client.CoreV1().Pods(namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
					Container: selected, Previous: previous, Follow: false, Timestamps: true,
					TailLines: &tail, LimitBytes: &bytesLimit, SinceSeconds: &since,
				}).Stream(ctx)
				if err != nil {
					return nil, err
				}
				defer stream.Close()
				return io.ReadAll(io.LimitReader(stream, logBytes+1))
			})
			logObservation.Format = "log"
			logObservation.ResourceVersion = pod.ResourceVersion
			if len(logObservation.Errors) == 0 {
				logObservation.State = "sampled"
				logObservation.Notes = append(logObservation.Notes, "Sample limited to the last 15 minutes, 100 lines, and 16 KB; older or rotated logs may be absent")
				var logStats redact.Stats
				logText := string(logs)
				if len(logs) > logBytes {
					logText, _ = redact.TruncateUTF8Bytes(logs, logBytes, "")
					logStats.Truncations++
					logObservation.Notes = append(logObservation.Notes, "Server response exceeded the byte limit; extra content was discarded")
				}
				var payloadStats redact.Stats
				logObservation.Payload, payloadStats = boundedLogPayloadWithStats(logText, &logObservation)
				logStats.Add(payloadStats)
				c.addRedactStats(logStats)
				if selectionNote != "" {
					logObservation.Notes = append(logObservation.Notes, selectionNote)
				}
			}
			pending = append(pending, logObservation)
		}
	}

	c.objectEvents("Pod events", actual, pod.Namespace, pod.UID)

	// Adaptive reads (PVC, ResourceQuota, assigned Node) run on the unified Pod
	// collector; CollectCrashLoop preserves its fixed 7-read contract.
	if invKind != "crashloop" {
		c.collectPodAdaptiveContext(pod, actual)
	}

	// Logs cannot be tied to a UID in the API request itself. Do not publish them
	// as captured evidence until the pod and selected container are rechecked.
	final, identity := captureRead(c, "Pod identity verification", "kubernetes/pods", actual,
		fmt.Sprintf("GET pod namespace=%s name=%s expected_uid=%s", namespace, pod.Name, pod.UID),
		func(ctx context.Context) (*corev1.Pod, error) {
			return b.client.CoreV1().Pods(namespace).Get(ctx, pod.Name, metav1.GetOptions{})
		})
	verified := final != nil && final.Name == pod.Name && final.Namespace == namespace && final.UID == pod.UID
	logCheckContainer := selected
	if skipLogs {
		logCheckContainer = ""
	}
	initialInstance, finalInstance := containerInstance(pod, logCheckContainer), ""
	if verified {
		finalInstance = containerInstance(final, logCheckContainer)
	}
	containerUnverified := logCheckContainer != "" && (initialInstance == "" || finalInstance == "")
	containerChanged := verified && logCheckContainer != "" && initialInstance != finalInstance
	if final == nil {
		c.add(identity)
		c.limit("The final pod identity read failed; log content was discarded because its resource identity could not be verified")
	} else if !verified {
		c.changed(identity, string(pod.UID), string(final.UID), "Pod was replaced during collection; log content was discarded")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": pod.UID, "observed_uid": final.UID,
			"initial_resource_version": pod.ResourceVersion, "final_resource_version": final.ResourceVersion,
			"container": logCheckContainer, "container_changed": containerChanged, "container_verified": logCheckContainer != "" && !containerUnverified}, &identity)
		if pod.ResourceVersion != final.ResourceVersion || containerChanged {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "Pod state changed during collection; the original snapshot remains preserved")
		}
		if containerChanged {
			c.limit("The selected container restarted or changed during collection; log samples were discarded to avoid mixing container instances")
		}
		if containerUnverified {
			identity.State = "unavailable"
			identity.Errors = []string{"Pod UID was confirmed, but recorded container runtime identity was unavailable; log content was discarded"}
		}
		c.add(identity)
	}
	for _, item := range pending {
		if len(item.Errors) == 0 && (!verified || containerChanged || containerUnverified) {
			item.Payload = ""
			item.State = "changed"
			item.Errors = []string{"Log sample identity could not be verified against the initial pod/container; content discarded"}
		}
		c.add(item)
	}
	return c.caseData
}

func (c *captureSession) collectPodAdaptiveContext(pod *corev1.Pod, actual core.ResourceRef) {
	// 1. Referenced PVCs when Pod is Pending or ContainerCreating.
	if podNeedsPVCCheck(pod) {
		pvcs := podPVCRefs(pod.Spec.Volumes)
		for i := 0; i < min(len(pvcs), 3); i++ {
			if c.reads >= c.maxReads-1 {
				break
			}
			claimName, _ := pvcs[i].(string)
			if claimName == "" || len(validation.IsDNS1123Subdomain(claimName)) != 0 {
				continue
			}
			pvcRef := core.ResourceRef{Kind: "persistentvolumeclaims", Namespace: pod.Namespace, Name: claimName}
			pvcQuery := fmt.Sprintf("GET pvc namespace=%s name=%s", pod.Namespace, claimName)
			pvcObj, pvcObs := captureRead(c, "Referenced PVC · "+claimName, "kubernetes/persistentvolumeclaims", pvcRef, pvcQuery, func(ctx context.Context) (*corev1.PersistentVolumeClaim, error) {
				return c.backend.client.CoreV1().PersistentVolumeClaims(pod.Namespace).Get(ctx, claimName, metav1.GetOptions{})
			})
			if pvcObj == nil {
				c.add(pvcObs)
				continue
			}
			pvcObs.ResourceVersion = pvcObj.ResourceVersion
			pvcRes, pvcStats := pvcResourceWithStats(pvcObj)
			c.resourceWithStats(pvcObs, pvcRes, pvcStats)
		}
	}

	// 2. Namespace ResourceQuotas when Pod is unschedulable with no assigned node.
	if podUnschedulable(pod) && c.reads < c.maxReads-1 {
		qQuery := fmt.Sprintf("LIST resourcequotas namespace=%s limit=20", pod.Namespace)
		qList, qObs := captureRead(c, "Namespace ResourceQuotas", "kubernetes/resourcequotas", actual, qQuery, func(ctx context.Context) (*corev1.ResourceQuotaList, error) {
			return c.backend.client.CoreV1().ResourceQuotas(pod.Namespace).List(ctx, metav1.ListOptions{Limit: 20})
		})
		if qList == nil {
			c.add(qObs)
		} else {
			quotas := make([]core.Resource, 0, min(len(qList.Items), 20))
			for i := range min(len(qList.Items), 20) {
				qRes, qStats := resourceQuotaResourceWithStats(&qList.Items[i])
				c.addRedactStats(qStats)
				quotas = append(quotas, qRes)
			}
			qObs.ResourceVersion = qList.ResourceVersion
			more := qList.Continue != "" || len(qList.Items) > 20
			c.page(&qObs, "quotas", quotas, len(quotas), more, map[string]any{"count": len(quotas)})
			c.add(qObs)
		}
	}

	// 3. Assigned Node snapshot when Pod is OOMKilled, Evicted, or Unknown.
	if podNeedsNodeCheck(pod) && c.reads < c.maxReads-1 {
		nodeName := pod.Spec.NodeName
		if len(validation.IsDNS1123Subdomain(nodeName)) == 0 {
			nodeRef := core.ResourceRef{Kind: "nodes", Name: nodeName}
			nodeQuery := fmt.Sprintf("GET node name=%s", nodeName)
			nodeObj, nodeObs := captureRead(c, "Assigned Node · "+nodeName, "kubernetes/nodes", nodeRef, nodeQuery, func(ctx context.Context) (*corev1.Node, error) {
				return c.backend.client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
			})
			if nodeObj == nil {
				c.add(nodeObs)
			} else {
				nodeObs.ResourceVersion = nodeObj.ResourceVersion
				nodeRes, nodeStats := nodeResourceWithStats(nodeObj)
				c.resourceWithStats(nodeObs, nodeRes, nodeStats)
			}
		}
	}
}

func podNeedsPVCCheck(pod *corev1.Pod) bool {
	if len(pod.Spec.Volumes) == 0 {
		return false
	}
	if pod.Status.Phase == corev1.PodPending {
		return true
	}
	for i := range pod.Status.ContainerStatuses {
		if w := pod.Status.ContainerStatuses[i].State.Waiting; w != nil && w.Reason == "ContainerCreating" {
			return true
		}
	}
	for i := range pod.Status.InitContainerStatuses {
		if w := pod.Status.InitContainerStatuses[i].State.Waiting; w != nil && w.Reason == "ContainerCreating" {
			return true
		}
	}
	return false
}

func podUnschedulable(pod *corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodPending || pod.Spec.NodeName != "" {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
			return true
		}
	}
	return false
}

func containerStatusesNeedNodeCheck(statuses []corev1.ContainerStatus) bool {
	for i := range statuses {
		cs := &statuses[i]
		if cs.State.Terminated != nil && (cs.State.Terminated.Reason == "OOMKilled" || cs.State.Terminated.ExitCode == 137) {
			return true
		}
		if cs.LastTerminationState.Terminated != nil && (cs.LastTerminationState.Terminated.Reason == "OOMKilled" || cs.LastTerminationState.Terminated.ExitCode == 137) {
			return true
		}
	}
	return false
}

func podNeedsNodeCheck(pod *corev1.Pod) bool {
	if pod.Spec.NodeName == "" {
		return false
	}
	if pod.Status.Reason == "Evicted" || pod.Status.Phase == corev1.PodUnknown {
		return true
	}
	return containerStatusesNeedNodeCheck(pod.Status.ContainerStatuses) ||
		containerStatusesNeedNodeCheck(pod.Status.InitContainerStatuses)
}

func findContainerStatus(pod *corev1.Pod, name string) *corev1.ContainerStatus {
	for i := range pod.Status.ContainerStatuses {
		if pod.Status.ContainerStatuses[i].Name == name {
			return &pod.Status.ContainerStatuses[i]
		}
	}
	for i := range pod.Status.InitContainerStatuses {
		if pod.Status.InitContainerStatuses[i].Name == name {
			return &pod.Status.InitContainerStatuses[i]
		}
	}
	return nil
}

func containerNeverStarted(pod *corev1.Pod, name string) bool {
	item := findContainerStatus(pod, name)
	if item == nil {
		return false
	}
	if item.RestartCount > 0 || item.LastTerminationState.Terminated != nil || item.State.Running != nil || item.State.Terminated != nil {
		return false
	}
	if item.State.Waiting != nil {
		switch item.State.Waiting.Reason {
		case "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "ContainerCreating", "InvalidImageName":
			return true
		}
	}
	return false
}

func failingContainer(pod *corev1.Pod, selected string) (string, string) {
	names := map[string]bool{}
	for _, item := range pod.Spec.Containers {
		names[item.Name] = true
	}
	for _, item := range pod.Spec.InitContainers {
		names[item.Name] = true
	}
	states := append(append([]corev1.ContainerStatus{}, pod.Status.ContainerStatuses...), pod.Status.InitContainerStatuses...)
	crashing := []string{}
	terminatedOrError := []string{}
	restarting := []string{}
	for _, item := range states {
		if !names[item.Name] {
			continue
		}
		if item.State.Waiting != nil && item.State.Waiting.Reason == "CrashLoopBackOff" {
			crashing = append(crashing, item.Name)
			continue
		}
		if isActiveFailureState(item.State) {
			terminatedOrError = append(terminatedOrError, item.Name)
			continue
		}
		if !item.Ready && item.RestartCount > 0 && item.LastTerminationState.Terminated != nil && item.LastTerminationState.Terminated.ExitCode != 0 {
			restarting = append(restarting, item.Name)
		}
	}
	if selected != "" {
		if !names[selected] {
			return "", "Selected container is absent from the captured pod; no logs were read"
		}
		for _, name := range crashing {
			if name == selected {
				return selected, ""
			}
		}
		return selected, "Selected container was not currently waiting in CrashLoopBackOff; the incident may have recovered or changed"
	}
	if len(crashing) == 1 {
		return crashing[0], ""
	}
	if len(crashing) > 1 {
		return "", "Multiple containers are in CrashLoopBackOff; select one explicitly: " + strings.Join(crashing[:min(len(crashing), 20)], ", ")
	}
	if len(terminatedOrError) == 1 {
		return terminatedOrError[0], "Selected container was in a failed/terminated state rather than CrashLoopBackOff at capture time"
	}
	if len(terminatedOrError) > 1 {
		return "", "Multiple containers are in a failed/terminated state; select one explicitly: " + strings.Join(terminatedOrError[:min(len(terminatedOrError), 20)], ", ")
	}
	if len(restarting) == 1 {
		return restarting[0], "Selected container was restarting after a non-zero exit (between CrashLoopBackOff intervals) at capture time"
	}
	if len(restarting) > 1 {
		return "", "Multiple unready containers have recent non-zero restarts; select one explicitly: " + strings.Join(restarting[:min(len(restarting), 20)], ", ")
	}
	return "", "No container is currently in CrashLoopBackOff; choose a container explicitly if historical logs are needed"
}

func isActiveFailureState(state corev1.ContainerState) bool {
	if state.Terminated != nil && state.Terminated.ExitCode != 0 {
		return true
	}
	if state.Waiting != nil {
		switch state.Waiting.Reason {
		case "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "RunContainerError", "OOMKilled", "InvalidImageName":
			return true
		}
	}
	return false
}

func containerInstance(pod *corev1.Pod, name string) string {
	if name == "" {
		return ""
	}
	item := findContainerStatus(pod, name)
	if item == nil {
		return ""
	}
	last, current, started := "", "", ""
	identifiable := item.ContainerID != "" || item.RestartCount > 0
	if item.LastTerminationState.Terminated != nil {
		terminated := item.LastTerminationState.Terminated
		last = terminated.ContainerID + "/" + terminated.FinishedAt.Time.Format(time.RFC3339Nano)
		identifiable = identifiable || terminated.ContainerID != "" || !terminated.FinishedAt.IsZero()
	}
	if item.State.Terminated != nil {
		terminated := item.State.Terminated
		current = terminated.ContainerID + "/" + terminated.FinishedAt.Time.Format(time.RFC3339Nano)
		identifiable = identifiable || terminated.ContainerID != "" || !terminated.FinishedAt.IsZero()
	}
	if item.State.Running != nil && !item.State.Running.StartedAt.IsZero() {
		started = item.State.Running.StartedAt.Time.Format(time.RFC3339Nano)
		identifiable = true
	}
	if !identifiable {
		return ""
	}
	return fmt.Sprintf("%s/%d/%s/%s/%s", item.ContainerID, item.RestartCount, last, current, started)
}

// API limits are requested, then enforced locally as well. Redaction can expand
// short values, so bound its result without inserting text into a cited log line.
func boundedLogPayload(raw string, observation *core.Observation) string {
	payload, _ := boundedLogPayloadWithStats(raw, observation)
	return payload
}

func boundedLogPayloadWithStats(raw string, observation *core.Observation) (string, redact.Stats) {
	payload, stats := redact.TextWithStats(raw, -1)
	lines := strings.Split(strings.TrimSuffix(payload, "\n"), "\n")
	if len(lines) > 100 {
		payload = strings.Join(lines[:100], "\n")
		observation.Notes = append(observation.Notes, "Server returned more than 100 lines; extra lines were discarded")
		stats.Truncations++
	}
	if sanitized, truncated := redact.TruncateUTF8String(payload, logBytes, ""); truncated {
		payload = sanitized
		observation.Notes = append(observation.Notes, "Redacted log text exceeded 16 KB; extra content was discarded")
		stats.Truncations++
	} else {
		payload = sanitized
	}
	return payload, stats
}
