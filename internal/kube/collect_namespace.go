package kube

import (
	"context"
	"fmt"
	"sort"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

func (b *Backend) collectNamespace(ctx context.Context, namespace string, onEvent func(string)) *core.Investigation {
	scope, err := b.scope("pods", namespace)
	target := core.ResourceRef{Kind: "namespace", Namespace: scope, Name: scope}
	if target.Name == "" {
		target.Name = "all-namespaces"
	}
	c, cancel := newCaptureSession(b, ctx, "namespace", scope, target, namespaceMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	if err != nil {
		c.gap("Namespace scope", "kubernetes/namespaces", target, "", err.Error())
		return c.caseData
	}
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Namespace snapshot examines bounded pages (up to 100 Pods/Deployments, 50 Services, and 50 Warning Events), prioritizing unhealthy workloads and newest events before capping")

	// 1. Bounded Pods page (healthy pods kept as counts only; unhealthy sorted by severity & restarts before truncating).
	podQuery := fmt.Sprintf("LIST pods namespace=%s limit=100", scope)
	podList, podObs := captureRead(c, "Namespace Pods", "kubernetes/pods", target, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
		return b.client.CoreV1().Pods(scope).List(ctx, metav1.ListOptions{Limit: 100})
	})
	if podList == nil {
		c.add(podObs)
	} else {
		type rankedPod struct {
			pod      *corev1.Pod
			severity int
			restarts int32
		}
		unhealthyRaw := make([]rankedPod, 0, min(len(podList.Items), 32))
		healthyCount := 0
		for i := range podList.Items {
			item := &podList.Items[i]
			if scope != "" && item.Namespace != scope {
				continue
			}
			if isPodHealthy(item) {
				healthyCount++
				continue
			}
			unhealthyRaw = append(unhealthyRaw, rankedPod{
				pod:      item,
				severity: podSeverity(item),
				restarts: podTotalRestarts(item),
			})
		}
		sort.SliceStable(unhealthyRaw, func(i, j int) bool {
			if unhealthyRaw[i].severity != unhealthyRaw[j].severity {
				return unhealthyRaw[i].severity > unhealthyRaw[j].severity
			}
			if unhealthyRaw[i].restarts != unhealthyRaw[j].restarts {
				return unhealthyRaw[i].restarts > unhealthyRaw[j].restarts
			}
			return unhealthyRaw[i].pod.CreationTimestamp.After(unhealthyRaw[j].pod.CreationTimestamp.Time)
		})
		capped := min(len(unhealthyRaw), 20)
		unhealthy := make([]core.Resource, 0, capped)
		for i := 0; i < capped; i++ {
			r, st := podResourceWithStats(unhealthyRaw[i].pod)
			c.addRedactStats(st)
			unhealthy = append(unhealthy, r)
			c.addResource(r)
		}
		fetchedCount := healthyCount + len(unhealthyRaw)
		omittedCount := len(unhealthyRaw) - capped
		truncated := podList.Continue != "" || len(podList.Items) >= 100 || omittedCount > 0
		podObs.State, podObs.ResourceVersion = "sampled", podList.ResourceVersion
		if truncated {
			c.limit("Namespace Pods sample was bounded (up to 100 fetched, top 20 unhealthy retained); additional pods may exist")
		}
		podObs.Payload = c.json(map[string]any{
			"total_sampled":   len(podList.Items),
			"fetched_count":   fetchedCount,
			"retained_count":  len(unhealthy),
			"omitted_count":   omittedCount,
			"healthy_count":   healthyCount,
			"unhealthy_count": len(unhealthyRaw),
			"unhealthy_pods":  unhealthy,
			"truncated":       truncated,
		}, &podObs)
		c.add(podObs)
	}

	// 2. Bounded Deployments page (degraded sorted before progressing before capping).
	depQuery := fmt.Sprintf("LIST deployments namespace=%s limit=100", scope)
	depList, depObs := captureRead(c, "Namespace Deployments", "kubernetes/deployments", target, depQuery, func(ctx context.Context) (*appsv1.DeploymentList, error) {
		return b.client.AppsV1().Deployments(scope).List(ctx, metav1.ListOptions{Limit: 100})
	})
	if depList == nil {
		c.add(depObs)
	} else {
		type rankedDep struct {
			dep      *appsv1.Deployment
			degraded bool
		}
		unhealthyDeps := make([]rankedDep, 0, min(len(depList.Items), 20))
		availableCount := 0
		for i := range depList.Items {
			item := &depList.Items[i]
			if scope != "" && item.Namespace != scope {
				continue
			}
			status := deploymentStatus(item)
			if status == "Available" || status == "ScaledToZero" {
				availableCount++
				continue
			}
			unhealthyDeps = append(unhealthyDeps, rankedDep{
				dep:      item,
				degraded: status == "Degraded" || status == "Unavailable",
			})
		}
		sort.SliceStable(unhealthyDeps, func(i, j int) bool {
			if unhealthyDeps[i].degraded != unhealthyDeps[j].degraded {
				return unhealthyDeps[i].degraded
			}
			return unhealthyDeps[i].dep.Name < unhealthyDeps[j].dep.Name
		})
		capped := min(len(unhealthyDeps), 20)
		degraded := make([]core.Resource, 0, capped)
		for i := 0; i < capped; i++ {
			r, st := deploymentResourceWithStats(unhealthyDeps[i].dep)
			c.addRedactStats(st)
			degraded = append(degraded, r)
			c.addResource(r)
		}
		fetchedCount := availableCount + len(unhealthyDeps)
		omittedCount := len(unhealthyDeps) - capped
		truncated := depList.Continue != "" || len(depList.Items) >= 100 || omittedCount > 0
		depObs.State, depObs.ResourceVersion = "sampled", depList.ResourceVersion
		if truncated {
			c.limit("Namespace Deployments sample was bounded; additional deployments may exist")
		}
		depObs.Payload = c.json(map[string]any{
			"total_sampled":        len(depList.Items),
			"fetched_count":        fetchedCount,
			"retained_count":       len(degraded),
			"omitted_count":        omittedCount,
			"available_count":      availableCount,
			"degraded_count":       len(unhealthyDeps),
			"degraded_deployments": degraded,
			"truncated":            truncated,
		}, &depObs)
		c.add(depObs)
	}

	// 3. Bounded Services page (up to 50 fetched, 20 retained).
	svcQuery := fmt.Sprintf("LIST services namespace=%s limit=50", scope)
	svcList, svcObs := captureRead(c, "Namespace Services", "kubernetes/services", target, svcQuery, func(ctx context.Context) (*corev1.ServiceList, error) {
		return b.client.CoreV1().Services(scope).List(ctx, metav1.ListOptions{Limit: 50})
	})
	if svcList == nil {
		c.add(svcObs)
	} else {
		const maxRetainedServices = 20
		fetched := 0
		services := make([]core.Resource, 0, min(len(svcList.Items), maxRetainedServices))
		for i := range svcList.Items {
			item := &svcList.Items[i]
			if scope != "" && item.Namespace != scope {
				continue
			}
			fetched++
			if len(services) < maxRetainedServices {
				r, st := serviceResourceWithStats(item)
				c.addRedactStats(st)
				services = append(services, r)
			}
		}
		retained := len(services)
		omitted := fetched - retained
		hasMorePages := svcList.Continue != ""
		truncated := hasMorePages || omitted > 0 || len(svcList.Items) >= 50
		svcObs.State, svcObs.ResourceVersion = "sampled", svcList.ResourceVersion
		if truncated {
			switch {
			case omitted > 0 && hasMorePages:
				note := fmt.Sprintf("Namespace Services sample was truncated: retained %d of %d fetched (%d omitted by the %d-Service cap, plus additional API pages)", retained, fetched, omitted, maxRetainedServices)
				svcObs.Notes = append(svcObs.Notes, note)
				c.limit(note)
			case omitted > 0:
				note := fmt.Sprintf("Namespace Services sample was truncated: retained %d of %d fetched (%d omitted by the %d-Service cap)", retained, fetched, omitted, maxRetainedServices)
				svcObs.Notes = append(svcObs.Notes, note)
				c.limit(note)
			default:
				note := "Namespace Services sample was truncated; additional Services exist beyond this page"
				svcObs.Notes = append(svcObs.Notes, note)
				c.limit(note)
			}
		}
		svcObs.Payload = c.json(map[string]any{
			"total_sampled":  fetched,
			"fetched_count":  fetched,
			"retained_count": retained,
			"omitted_count":  omitted,
			"services":       services,
			"truncated":      truncated,
		}, &svcObs)
		c.add(svcObs)
	}

	// 4. Bounded Warning Events page (sorted newest-first before capping to 30).
	evSelector := fields.OneTermEqualSelector("type", "Warning").String()
	evQuery := fmt.Sprintf("LIST events namespace=%s field_selector=%s limit=50", scope, evSelector)
	evList, evObs := captureRead(c, "Namespace Warning events", "kubernetes/events", target, evQuery, func(ctx context.Context) (*corev1.EventList, error) {
		return b.client.CoreV1().Events(scope).List(ctx, metav1.ListOptions{FieldSelector: evSelector, Limit: 50})
	})
	if evList == nil {
		c.add(evObs)
	} else {
		type timedEvent struct {
			ev *corev1.Event
			ts time.Time
		}
		rawEvents := make([]timedEvent, 0, len(evList.Items))
		for i := range evList.Items {
			event := &evList.Items[i]
			if scope != "" && event.Namespace != scope {
				continue
			}
			if event.Type != "" && event.Type != "Warning" {
				continue
			}
			rawEvents = append(rawEvents, timedEvent{ev: event, ts: eventTime(event)})
		}
		sort.SliceStable(rawEvents, func(i, j int) bool {
			return rawEvents[i].ts.After(rawEvents[j].ts)
		})
		capped := min(len(rawEvents), crashLoopEventLimit)
		events := make([]core.Resource, 0, capped)
		for i := 0; i < capped; i++ {
			event := *rawEvents[i].ev
			var stats redact.Stats
			event.Message, stats = redact.TextWithStats(event.Message, 1000)
			c.addRedactStats(stats)
			r, resStats := eventResourceWithStats(&event)
			c.addRedactStats(resStats)
			if validRef(r.Ref) {
				events = append(events, r)
			}
		}
		truncated := evList.Continue != "" || len(rawEvents) > capped
		evObs.State, evObs.ResourceVersion = "sampled", evList.ResourceVersion
		if truncated {
			c.limit("Namespace Warning events page was bounded; additional events may exist")
		}
		evObs.Payload = c.json(map[string]any{"events": events, "matched_count": len(events), "truncated": truncated}, &evObs)
		c.add(evObs)
	}

	return c.caseData
}

func containerStatusSeverity(statuses []corev1.ContainerStatus) int {
	best := 0
	for i := range statuses {
		cs := &statuses[i]
		if cs.State.Waiting != nil {
			switch cs.State.Waiting.Reason {
			case "CrashLoopBackOff", "OOMKilled":
				return 5
			case "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError":
				if best < 4 {
					best = 4
				}
			}
		}
		if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 && best < 4 {
			best = 4
		}
		if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
			return 5
		}
	}
	return best
}

func podSeverity(pod *corev1.Pod) int {
	if pod.Status.Reason == "Evicted" || pod.Status.Phase == corev1.PodFailed {
		return 5
	}
	best := containerStatusSeverity(pod.Status.ContainerStatuses)
	if best == 5 {
		return 5
	}
	if initBest := containerStatusSeverity(pod.Status.InitContainerStatuses); initBest > best {
		best = initBest
	}
	if best > 0 {
		return best
	}
	if pod.Status.Phase == corev1.PodPending {
		return 3
	}
	return 2
}

func podTotalRestarts(pod *corev1.Pod) int32 {
	var total int32
	for _, cs := range pod.Status.ContainerStatuses {
		total += cs.RestartCount
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		total += cs.RestartCount
	}
	return total
}

func eventTime(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	return ev.CreationTimestamp.Time
}
