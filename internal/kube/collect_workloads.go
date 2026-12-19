package kube

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

func (b *Backend) collectDeployment(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "deployment", target.Namespace, target, workloadMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	namespace, err := b.scope("deployments", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		msg := "A valid Deployment name and namespace are required"
		if err != nil {
			msg = err.Error()
		}
		c.gap("Target Deployment", "kubernetes/deployments", target, "", msg)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")
	c.limit("Only current sanitized workload state and bounded ReplicaSet, Pod, and Event pages are collected")

	query := fmt.Sprintf("GET deployment namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	dep, obs := captureRead(c, "Deployment snapshot", "kubernetes/deployments", target, query, func(ctx context.Context) (*appsv1.Deployment, error) {
		return b.client.AppsV1().Deployments(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if dep == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("deployments", dep.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected Deployment identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, dep.ResourceVersion
	depRes, depStats := deploymentResourceWithStats(dep)
	c.resourceWithStats(obs, depRes, depStats)
	c.objectEvents("Deployment events", actual, namespace, dep.UID)

	selectorStr := selectorString(dep.Spec.Selector)
	rsQuery := fmt.Sprintf("LIST replicasets namespace=%s label_selector=%s limit=50", namespace, redactedSelectorString(dep.Spec.Selector))
	rsList, rsObs := captureRead(c, "Owned ReplicaSets", "kubernetes/replicasets", actual, rsQuery, func(ctx context.Context) (*appsv1.ReplicaSetList, error) {
		return b.client.AppsV1().ReplicaSets(namespace).List(ctx, metav1.ListOptions{LabelSelector: selectorStr, Limit: 50})
	})
	var newestRS *appsv1.ReplicaSet
	if rsList == nil {
		c.add(rsObs)
	} else {
		type rankedRS struct {
			rs  *appsv1.ReplicaSet
			rev int
		}
		owned := make([]rankedRS, 0, len(rsList.Items))
		for i := range rsList.Items {
			item := &rsList.Items[i]
			if isOwnedByUID(item.ObjectMeta, dep.UID) && item.Namespace == namespace {
				rev, _ := strconv.Atoi(item.Annotations["deployment.kubernetes.io/revision"])
				owned = append(owned, rankedRS{rs: item, rev: rev})
			}
		}
		sort.SliceStable(owned, func(i, j int) bool {
			if owned[i].rev != owned[j].rev {
				return owned[i].rev > owned[j].rev
			}
			return owned[i].rs.CreationTimestamp.After(owned[j].rs.CreationTimestamp.Time)
		})
		rsResources := make([]core.Resource, 0, min(len(owned), 10))
		for i := 0; i < min(len(owned), 10); i++ {
			r, st := replicaSetResourceWithStats(owned[i].rs)
			c.addRedactStats(st)
			rsResources = append(rsResources, r)
			c.addResource(r)
		}
		if len(owned) > 0 {
			newestRS = owned[0].rs
		}
		truncated := rsList.Continue != "" || len(owned) > 10
		rsObs.State, rsObs.ResourceVersion = "sampled", rsList.ResourceVersion
		if truncated {
			c.limit("Owned ReplicaSets sample was bounded; older revisions may be omitted")
		}
		rsObs.Payload = c.json(map[string]any{"replicasets": rsResources, "matched_count": len(owned), "truncated": truncated}, &rsObs)
		c.add(rsObs)
	}

	if newestRS != nil {
		rsRef := resourceRef("replicasets", newestRS.ObjectMeta)
		c.objectEvents("Newest ReplicaSet events", rsRef, namespace, newestRS.UID)
		c.sampleControllerPods("Deployment child Pods", actual, namespace, newestRS.UID, newestRS.Spec.Selector, 2)
	}

	// Final Deployment identity verification.
	final, identity := captureRead(c, "Deployment identity verification", "kubernetes/deployments", actual, query, func(ctx context.Context) (*appsv1.Deployment, error) {
		return b.client.AppsV1().Deployments(namespace).Get(ctx, dep.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != dep.UID || final.Name != dep.Name || final.Namespace != namespace {
		c.changed(identity, string(dep.UID), string(final.UID), "Deployment was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{
			"expected_uid": dep.UID, "observed_uid": final.UID,
			"initial_resource_version": dep.ResourceVersion, "final_resource_version": final.ResourceVersion,
		}, &identity)
		if final.ResourceVersion != dep.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "Deployment state changed during collection; the initial snapshot remains preserved")
		}
		c.add(identity)
	}
	return c.caseData
}

func (b *Backend) collectStatefulSet(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "statefulset", target.Namespace, target, workloadMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	namespace, err := b.scope("statefulsets", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		msg := "A valid StatefulSet name and namespace are required"
		if err != nil {
			msg = err.Error()
		}
		c.gap("Target StatefulSet", "kubernetes/statefulsets", target, "", msg)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")

	query := fmt.Sprintf("GET statefulset namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	sts, obs := captureRead(c, "StatefulSet snapshot", "kubernetes/statefulsets", target, query, func(ctx context.Context) (*appsv1.StatefulSet, error) {
		return b.client.AppsV1().StatefulSets(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if sts == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("statefulsets", sts.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected StatefulSet identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, sts.ResourceVersion
	stsRes, stsStats := statefulSetResourceWithStats(sts)
	c.resourceWithStats(obs, stsRes, stsStats)
	c.objectEvents("StatefulSet events", actual, namespace, sts.UID)
	c.sampleControllerPods("StatefulSet child Pods", actual, namespace, sts.UID, sts.Spec.Selector, 2)

	final, identity := captureRead(c, "StatefulSet identity verification", "kubernetes/statefulsets", actual, query, func(ctx context.Context) (*appsv1.StatefulSet, error) {
		return b.client.AppsV1().StatefulSets(namespace).Get(ctx, sts.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != sts.UID || final.Name != sts.Name || final.Namespace != namespace {
		c.changed(identity, string(sts.UID), string(final.UID), "StatefulSet was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": sts.UID, "observed_uid": final.UID, "initial_resource_version": sts.ResourceVersion, "final_resource_version": final.ResourceVersion}, &identity)
		if final.ResourceVersion != sts.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "StatefulSet state changed during collection; the initial snapshot remains preserved")
		}
		c.add(identity)
	}
	return c.caseData
}

func (b *Backend) collectDaemonSet(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "daemonset", target.Namespace, target, workloadMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	namespace, err := b.scope("daemonsets", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		msg := "A valid DaemonSet name and namespace are required"
		if err != nil {
			msg = err.Error()
		}
		c.gap("Target DaemonSet", "kubernetes/daemonsets", target, "", msg)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")

	query := fmt.Sprintf("GET daemonset namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	ds, obs := captureRead(c, "DaemonSet snapshot", "kubernetes/daemonsets", target, query, func(ctx context.Context) (*appsv1.DaemonSet, error) {
		return b.client.AppsV1().DaemonSets(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if ds == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("daemonsets", ds.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected DaemonSet identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, ds.ResourceVersion
	dsRes, dsStats := daemonSetResourceWithStats(ds)
	c.resourceWithStats(obs, dsRes, dsStats)
	c.objectEvents("DaemonSet events", actual, namespace, ds.UID)
	c.sampleControllerPods("DaemonSet child Pods", actual, namespace, ds.UID, ds.Spec.Selector, 2)

	final, identity := captureRead(c, "DaemonSet identity verification", "kubernetes/daemonsets", actual, query, func(ctx context.Context) (*appsv1.DaemonSet, error) {
		return b.client.AppsV1().DaemonSets(namespace).Get(ctx, ds.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != ds.UID || final.Name != ds.Name || final.Namespace != namespace {
		c.changed(identity, string(ds.UID), string(final.UID), "DaemonSet was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": ds.UID, "observed_uid": final.UID, "initial_resource_version": ds.ResourceVersion, "final_resource_version": final.ResourceVersion}, &identity)
		if final.ResourceVersion != ds.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "DaemonSet state changed during collection; the initial snapshot remains preserved")
		}
		c.add(identity)
	}
	return c.caseData
}

func (b *Backend) collectJob(ctx context.Context, target core.ResourceRef, onEvent func(string)) *core.Investigation {
	c, cancel := newCaptureSession(b, ctx, "job", target.Namespace, target, workloadMaxReads, onEvent)
	defer cancel()
	defer c.finish()

	namespace, err := b.scope("jobs", target.Namespace)
	if err != nil || namespace == "" || len(validation.IsDNS1123Subdomain(target.Name)) != 0 {
		msg := "A valid Job name and namespace are required"
		if err != nil {
			msg = err.Error()
		}
		c.gap("Target Job", "kubernetes/jobs", target, "", msg)
		return c.caseData
	}
	target.Namespace = namespace
	c.caseData.Namespace, c.caseData.Target = namespace, target
	c.limit("Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read")

	query := fmt.Sprintf("GET job namespace=%s name=%s expected_uid=%s", namespace, target.Name, target.UID)
	job, obs := captureRead(c, "Job snapshot", "kubernetes/jobs", target, query, func(ctx context.Context) (*batchv1.Job, error) {
		return b.client.BatchV1().Jobs(namespace).Get(ctx, target.Name, metav1.GetOptions{})
	})
	if job == nil {
		c.add(obs)
		return c.caseData
	}
	actual := resourceRef("jobs", job.ObjectMeta)
	if actual.Name != target.Name || actual.Namespace != namespace || actual.UID == "" || (target.UID != "" && target.UID != actual.UID) {
		c.changed(obs, target.UID, actual.UID, "Selected Job identity changed; refresh before investigating its replacement")
		return c.caseData
	}
	c.caseData.Target = actual
	obs.Ref, obs.ResourceVersion = actual, job.ResourceVersion
	jobRes, jobStats := jobResourceWithStats(job)
	c.resourceWithStats(obs, jobRes, jobStats)
	for _, owner := range job.OwnerReferences {
		if owner.Controller != nil && *owner.Controller && owner.APIVersion == "batch/v1" && owner.Kind == "CronJob" {
			c.owners(job.ObjectMeta, actual, false)
			break
		}
	}
	c.objectEvents("Job events", actual, namespace, job.UID)
	c.sampleControllerPods("Job Pods", actual, namespace, job.UID, job.Spec.Selector, 2)

	final, identity := captureRead(c, "Job identity verification", "kubernetes/jobs", actual, query, func(ctx context.Context) (*batchv1.Job, error) {
		return b.client.BatchV1().Jobs(namespace).Get(ctx, job.Name, metav1.GetOptions{})
	})
	if final == nil {
		c.add(identity)
	} else if final.UID != job.UID || final.Name != job.Name || final.Namespace != namespace {
		c.changed(identity, string(job.UID), string(final.UID), "Job was replaced during collection")
	} else {
		identity.ResourceVersion = final.ResourceVersion
		identity.Payload = c.json(map[string]any{"expected_uid": job.UID, "observed_uid": final.UID, "initial_resource_version": job.ResourceVersion, "final_resource_version": final.ResourceVersion}, &identity)
		if final.ResourceVersion != job.ResourceVersion {
			identity.State = "changed"
			identity.Notes = append(identity.Notes, "Job state changed during collection; the initial snapshot remains preserved")
		}
		c.add(identity)
	}
	return c.caseData
}

func (c *captureSession) sampleControllerPods(title string, controllerRef core.ResourceRef, namespace string, ownerUID types.UID, sel *metav1.LabelSelector, maxDetailed int) {
	rawSelector := selectorString(sel)
	query := fmt.Sprintf("LIST pods namespace=%s label_selector=%s limit=50", namespace, redactedSelectorString(sel))
	podList, obs := captureRead(c, title, "kubernetes/pods", controllerRef, query, func(ctx context.Context) (*corev1.PodList, error) {
		return c.backend.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: rawSelector, Limit: 50})
	})
	if podList == nil {
		c.add(obs)
		return
	}
	owned := make([]*corev1.Pod, 0, len(podList.Items))
	unhealthy := make([]*corev1.Pod, 0, min(len(podList.Items), 16))
	for i := range podList.Items {
		item := &podList.Items[i]
		if !isOwnedByUID(item.ObjectMeta, ownerUID) || item.Namespace != namespace {
			continue
		}
		owned = append(owned, item)
		if !isPodHealthy(item) {
			unhealthy = append(unhealthy, item)
		}
	}
	// Prioritize unhealthy Pods first, then newest Pods.
	sort.SliceStable(unhealthy, func(i, j int) bool {
		return unhealthy[i].CreationTimestamp.After(unhealthy[j].CreationTimestamp.Time)
	})
	sample := make([]core.Resource, 0, min(len(owned), 10))
	for i := 0; i < min(len(unhealthy), 10); i++ {
		r, st := podResourceWithStats(unhealthy[i])
		c.addRedactStats(st)
		sample = append(sample, r)
		c.addResource(r)
	}
	for i := 0; i < len(owned) && len(sample) < 10; i++ {
		if !isPodHealthy(owned[i]) {
			continue
		}
		r, st := podResourceWithStats(owned[i])
		c.addRedactStats(st)
		sample = append(sample, r)
		c.addResource(r)
	}
	truncated := podList.Continue != "" || len(owned) > 10
	obs.State, obs.ResourceVersion = "sampled", podList.ResourceVersion
	if truncated {
		c.limit(title + " sample was bounded; additional pods may exist")
	}
	obs.Payload = c.json(map[string]any{
		"pods":            sample,
		"owned_count":     len(owned),
		"unhealthy_count": len(unhealthy),
		"truncated":       truncated,
	}, &obs)
	c.add(obs)

	// Capture events for up to maxDetailed failing/unready Pods within budget.
	for i := 0; i < min(len(unhealthy), maxDetailed); i++ {
		if c.reads >= c.maxReads-1 {
			break
		}
		podRef := resourceRef("pods", unhealthy[i].ObjectMeta)
		c.objectEvents("Child Pod events · "+unhealthy[i].Name, podRef, namespace, unhealthy[i].UID)
	}
}

func selectorString(sel *metav1.LabelSelector) string {
	if sel == nil {
		return ""
	}
	parsed, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return ""
	}
	return parsed.String()
}

// redactedSelectorString builds a safe display selector for Observation.Query
// without mutating the raw selector passed to metav1.ListOptions. Sensitive
// selector keys are scrubbed across both MatchLabels and MatchExpressions.
func redactedSelectorString(sel *metav1.LabelSelector) string {
	if sel == nil {
		return ""
	}
	var parts []string
	if len(sel.MatchLabels) > 0 {
		parts = append(parts, redactedEqualitySelectorString(sel.MatchLabels))
	}
	if len(sel.MatchExpressions) > 0 {
		exprs := make([]metav1.LabelSelectorRequirement, len(sel.MatchExpressions))
		copy(exprs, sel.MatchExpressions)
		sort.SliceStable(exprs, func(i, j int) bool {
			if exprs[i].Key != exprs[j].Key {
				return exprs[i].Key < exprs[j].Key
			}
			return exprs[i].Operator < exprs[j].Operator
		})
		for _, expr := range exprs {
			rk := redact.Text(expr.Key, 200)
			sensitive := redact.IsSensitiveKey(expr.Key) || redact.IsSensitiveKey(rk)
			switch expr.Operator {
			case metav1.LabelSelectorOpIn, metav1.LabelSelectorOpNotIn:
				op := "in"
				if expr.Operator == metav1.LabelSelectorOpNotIn {
					op = "notin"
				}
				vals := make([]string, 0, len(expr.Values))
				if sensitive {
					if len(expr.Values) > 0 {
						vals = append(vals, redact.Redacted)
					}
				} else {
					sortedVals := append([]string(nil), expr.Values...)
					sort.Strings(sortedVals)
					for _, v := range sortedVals {
						vals = append(vals, redact.Text(v, 200))
					}
				}
				parts = append(parts, fmt.Sprintf("%s %s (%s)", rk, op, strings.Join(vals, ",")))
			case metav1.LabelSelectorOpExists:
				parts = append(parts, rk)
			case metav1.LabelSelectorOpDoesNotExist:
				parts = append(parts, "!"+rk)
			default:
				parts = append(parts, rk)
			}
		}
	}
	return strings.Join(parts, ",")
}

func redactedEqualitySelectorString(sel map[string]string) string {
	if len(sel) == 0 {
		return ""
	}
	keys := make([]string, 0, len(sel))
	for k := range sel {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		rk := redact.Text(k, 200)
		v := sel[k]
		if redact.IsSensitiveKey(k) || redact.IsSensitiveKey(rk) {
			v = redact.Redacted
		} else {
			v = redact.Text(v, 200)
		}
		parts = append(parts, rk+"="+v)
	}
	return strings.Join(parts, ",")
}

func podConditionTrue(conditions []corev1.PodCondition, condType corev1.PodConditionType) bool {
	for _, c := range conditions {
		if c.Type == condType {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isPodHealthy(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	if pod.Status.Phase == corev1.PodSucceeded {
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.RestartCount > 0 || (cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0) {
				return false
			}
		}
		for _, cs := range pod.Status.InitContainerStatuses {
			if cs.RestartCount > 0 || (cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0) {
				return false
			}
		}
		return true
	}
	if pod.Status.Phase != corev1.PodRunning || len(pod.Spec.Containers) == 0 {
		return false
	}
	if !podConditionTrue(pod.Status.Conditions, corev1.PodReady) {
		return false
	}
	for _, gate := range pod.Spec.ReadinessGates {
		if !podConditionTrue(pod.Status.Conditions, gate.ConditionType) {
			return false
		}
	}
	regularStatuses := make(map[string]corev1.ContainerStatus, len(pod.Status.ContainerStatuses))
	for _, cs := range pod.Status.ContainerStatuses {
		regularStatuses[cs.Name] = cs
	}
	for _, c := range pod.Spec.Containers {
		cs, ok := regularStatuses[c.Name]
		if !ok || !cs.Ready || cs.RestartCount > 0 {
			return false
		}
	}
	initStatuses := make(map[string]corev1.ContainerStatus, len(pod.Status.InitContainerStatuses))
	for _, cs := range pod.Status.InitContainerStatuses {
		initStatuses[cs.Name] = cs
	}
	for _, c := range pod.Spec.InitContainers {
		cs, ok := initStatuses[c.Name]
		if !ok || cs.RestartCount > 0 {
			return false
		}
		if !cs.Ready && (cs.State.Terminated == nil || cs.State.Terminated.ExitCode != 0) {
			return false
		}
	}
	return true
}

func equalitySelectorString(sel map[string]string) string {
	if len(sel) == 0 {
		return ""
	}
	return labels.Set(sel).AsSelector().String()
}
