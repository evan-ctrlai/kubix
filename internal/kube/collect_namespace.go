package kube

import (
	"context"
	"fmt"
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
	defer func() { c.caseData.FinishedAt = time.Now().UTC() }()

	if err != nil {
		c.gap("Namespace scope", "kubernetes/namespaces", target, "", err.Error())
		return c.caseData
	}
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Namespace snapshot examines bounded pages (up to 50 Pods/Deployments/Services and 30 Warning Events)")

	// 1. Bounded Pods page (surface unhealthy pods first).
	podQuery := fmt.Sprintf("LIST pods namespace=%s limit=50", scope)
	podList, podObs := captureRead(c, "Namespace Pods", "kubernetes/pods", target, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
		return b.client.CoreV1().Pods(scope).List(ctx, metav1.ListOptions{Limit: 50})
	})
	if podList == nil {
		c.add(podObs)
	} else {
		unhealthy := make([]core.Resource, 0)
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
			r := podResource(item)
			unhealthy = append(unhealthy, r)
			c.addResource(r)
		}
		truncated := podList.Continue != "" || len(podList.Items) >= 50
		podObs.State, podObs.ResourceVersion = "sampled", podList.ResourceVersion
		if truncated {
			c.limit("Namespace Pods page was bounded at 50 items; additional pods may exist")
		}
		podObs.Payload = c.json(map[string]any{
			"total_sampled":   len(podList.Items),
			"healthy_count":   healthyCount,
			"unhealthy_count": len(unhealthy),
			"unhealthy_pods":  unhealthy[:min(len(unhealthy), 20)],
			"truncated":       truncated,
		}, &podObs)
		c.add(podObs)
	}

	// 2. Bounded Deployments page.
	depQuery := fmt.Sprintf("LIST deployments namespace=%s limit=50", scope)
	depList, depObs := captureRead(c, "Namespace Deployments", "kubernetes/deployments", target, depQuery, func(ctx context.Context) (*appsv1.DeploymentList, error) {
		return b.client.AppsV1().Deployments(scope).List(ctx, metav1.ListOptions{Limit: 50})
	})
	if depList == nil {
		c.add(depObs)
	} else {
		degraded := make([]core.Resource, 0)
		availableCount := 0
		for i := range depList.Items {
			item := &depList.Items[i]
			if scope != "" && item.Namespace != scope {
				continue
			}
			r := deploymentResource(item)
			if r.Status == "Available" || r.Status == "ScaledToZero" {
				availableCount++
				continue
			}
			degraded = append(degraded, r)
			c.addResource(r)
		}
		truncated := depList.Continue != "" || len(depList.Items) >= 50
		depObs.State, depObs.ResourceVersion = "sampled", depList.ResourceVersion
		if truncated {
			c.limit("Namespace Deployments page was bounded at 50 items; additional deployments may exist")
		}
		depObs.Payload = c.json(map[string]any{
			"total_sampled":        len(depList.Items),
			"available_count":      availableCount,
			"degraded_count":       len(degraded),
			"degraded_deployments": degraded[:min(len(degraded), 20)],
			"truncated":            truncated,
		}, &depObs)
		c.add(depObs)
	}

	// 3. Bounded Services page.
	svcQuery := fmt.Sprintf("LIST services namespace=%s limit=50", scope)
	svcList, svcObs := captureRead(c, "Namespace Services", "kubernetes/services", target, svcQuery, func(ctx context.Context) (*corev1.ServiceList, error) {
		return b.client.CoreV1().Services(scope).List(ctx, metav1.ListOptions{Limit: 50})
	})
	if svcList == nil {
		c.add(svcObs)
	} else {
		services := make([]core.Resource, 0, min(len(svcList.Items), 20))
		for i := range svcList.Items {
			item := &svcList.Items[i]
			if scope != "" && item.Namespace != scope {
				continue
			}
			if len(services) < 20 {
				services = append(services, serviceResource(item))
			}
		}
		truncated := svcList.Continue != "" || len(svcList.Items) >= 50
		svcObs.State, svcObs.ResourceVersion = "sampled", svcList.ResourceVersion
		svcObs.Payload = c.json(map[string]any{
			"total_sampled": len(svcList.Items),
			"services":      services,
			"truncated":     truncated,
		}, &svcObs)
		c.add(svcObs)
	}

	// 4. Bounded Warning Events page.
	evSelector := fields.OneTermEqualSelector("type", "Warning").String()
	evQuery := fmt.Sprintf("LIST events namespace=%s field_selector=%s limit=%d", scope, evSelector, crashLoopEventLimit)
	evList, evObs := captureRead(c, "Namespace Warning events", "kubernetes/events", target, evQuery, func(ctx context.Context) (*corev1.EventList, error) {
		return b.client.CoreV1().Events(scope).List(ctx, metav1.ListOptions{FieldSelector: evSelector, Limit: crashLoopEventLimit})
	})
	if evList == nil {
		c.add(evObs)
	} else {
		events := make([]core.Resource, 0, min(len(evList.Items), crashLoopEventLimit))
		for _, event := range evList.Items[:min(len(evList.Items), crashLoopEventLimit)] {
			if scope != "" && event.Namespace != scope {
				continue
			}
			if event.Type != "" && event.Type != "Warning" {
				continue
			}
			var stats redact.Stats
			event.Message, stats = redact.TextWithStats(event.Message, 1000)
			c.addRedactStats(stats)
			r := eventResource(&event)
			if validRef(r.Ref) {
				events = append(events, r)
			}
		}
		truncated := evList.Continue != "" || len(evList.Items) > crashLoopEventLimit
		evObs.State, evObs.ResourceVersion = "sampled", evList.ResourceVersion
		if truncated {
			c.limit("Namespace Warning events page was bounded; additional events may exist")
		}
		evObs.Payload = c.json(map[string]any{"events": events, "matched_count": len(events), "truncated": truncated}, &evObs)
		c.add(evObs)
	}

	return c.caseData
}
