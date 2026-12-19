package kube

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
)

func (b *Backend) collectNode(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "node", "", target, nodeMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	if len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		c.gap("Target Node", "kubernetes/nodes", target, "", "A valid Node name is required")
		return c.caseData
	}
	target.Namespace = ""
	c.caseData.Namespace, c.caseData.Target = "", target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Only sanitized Node conditions, taints, capacity, bounded Node events, and non-Running Pods on this Node are collected")

	query := fmt.Sprintf("GET node name=%s expected_uid=%s", target.Name, target.UID)
	node, obs := captureRead(c, "Node snapshot", "kubernetes/nodes", target, query, func(ctx context.Context) (*corev1.Node, error) {
		return b.client.CoreV1().Nodes().Get(ctx, target.Name, metav1.GetOptions{})
	})
	if node == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("nodes", node.ObjectMeta)
	actual.Namespace = ""
	if actual.Name != target.Name || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected Node identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, node.ResourceVersion
	nodeRes, nodeStats := nodeResourceWithStats(node)
	c.resourceWithStats(obs, nodeRes, nodeStats)

	// Node events live in the default namespace on standard clusters, or cluster-wide when namespace="".
	eventNS := b.namespace
	c.objectEvents("Node events", actual, eventNS, node.UID)

	// Bounded sample of non-Running Pods scheduled on this Node (respecting backend namespace scope).
	podScope := b.namespace
	podSelector := fields.AndSelectors(
		fields.OneTermEqualSelector("spec.nodeName", node.Name),
		fields.OneTermNotEqualSelector("status.phase", string(corev1.PodRunning)),
	).String()
	podQuery := fmt.Sprintf("LIST pods namespace=%s field_selector=%s limit=30", podScope, podSelector)
	podList, podObs := captureRead(c, "Non-Running Pods on Node", "kubernetes/pods", actual, podQuery, func(ctx context.Context) (*corev1.PodList, error) {
		return b.client.CoreV1().Pods(podScope).List(ctx, metav1.ListOptions{FieldSelector: podSelector, Limit: 30})
	})
	if podList == nil {
		c.add(podObs)
	} else {
		pods := make([]core.Resource, 0, len(podList.Items))
		for i := range podList.Items {
			item := &podList.Items[i]
			if item.Spec.NodeName != node.Name || item.Status.Phase == corev1.PodRunning || item.Status.Phase == corev1.PodSucceeded {
				continue
			}
			r, st := podResourceWithStats(item)
			c.addRedactStats(st)
			pods = append(pods, r)
			c.addResource(r)
		}
		truncated := podList.Continue != "" || len(podList.Items) >= 30
		podObs.State, podObs.ResourceVersion = "sampled", podList.ResourceVersion
		if truncated {
			c.limit("Non-Running Pods sample on Node was bounded; additional pods may exist")
		}
		podObs.Payload = c.json(map[string]any{"pods": pods, "count": len(pods), "truncated": truncated}, &podObs)
		c.add(podObs)
	}

	final, identity := captureRead(c, "Node identity verification", "kubernetes/nodes", actual, query, func(ctx context.Context) (*corev1.Node, error) {
		return b.client.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != node.UID || final.Name != node.Name {
		c.changed(identity, string(node.UID), string(final.UID), "Node was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": node.UID, "observed_uid": final.UID, "initial_resource_version": node.ResourceVersion, "final_resource_version": final.ResourceVersion}, &identity)
		if final.ResourceVersion != node.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "Node state changed during collection; the initial snapshot remains preserved")
		}
		c.add(identity)
	}
	return c.caseData
}
