package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

const (
	crashLoopMaxReads    = 10
	podMaxReads          = 12
	workloadMaxReads     = 10
	serviceMaxReads      = 8
	nodeMaxReads         = 6
	namespaceMaxReads    = 8
	crashLoopTimeout     = 60 * time.Second
	crashLoopEventLimit  = 30
	observationByteLimit = 64 * 1024
)

var (
	_ core.CrashLoopCollector = (*Backend)(nil)
	_ core.ResourceCollector  = (*Backend)(nil)
)

type captureSession struct {
	backend  *Backend
	ctx      context.Context
	caseData *core.Investigation
	reads    int
	maxReads int
	onEvent  func(string)
}

type crashCapture = captureSession

func newCaptureSession(b *Backend, ctx context.Context, kind, namespace string, target core.ResourceRef, maxReads int, onEvent func(string)) (*captureSession, context.CancelFunc) {
	caseData := core.NewKindInvestigation(kind, b.contextName, namespace, target)
	ctx, cancel := context.WithTimeout(ctx, crashLoopTimeout)
	return &captureSession{
		backend:  b,
		ctx:      ctx,
		caseData: caseData,
		maxReads: maxReads,
		onEvent:  onEvent,
	}, cancel
}

// CollectInvestigation dispatches bounded, sequential, read-only evidence
// collection for any supported resource kind or namespace snapshot.
func (b *Backend) CollectInvestigation(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) *core.Investigation {
	switch target.Kind {
	case "pods":
		return b.collectPod(ctx, target, container, onEvent, "pod", podMaxReads)
	case "deployments":
		return b.collectDeployment(ctx, target, onEvent)
	case "statefulsets":
		return b.collectStatefulSet(ctx, target, onEvent)
	case "daemonsets":
		return b.collectDaemonSet(ctx, target, onEvent)
	case "jobs":
		return b.collectJob(ctx, target, onEvent)
	case "services":
		return b.collectService(ctx, target, onEvent)
	case "nodes":
		return b.collectNode(ctx, target, onEvent)
	case "namespace":
		return b.collectNamespace(ctx, target.Namespace, onEvent)
	default:
		c, cancel := newCaptureSession(b, ctx, "unsupported", target.Namespace, target, 1, onEvent)
		defer cancel()
		defer c.finish()
		c.gap("Target resource", "kubernetes", target, "", "Supported investigation kinds: pods, deployments, statefulsets, daemonsets, jobs, services, nodes, namespace")
		return c.caseData
	}
}

func (c *captureSession) finish() {
	c.caseData.FinishedAt = time.Now().UTC()
	if out := core.OutcomeFromContextErr(c.ctx.Err()); out != nil {
		c.caseData.Outcome = out
		return
	}
	out := core.EvaluateInvestigationOutcome(c.caseData)
	c.caseData.Outcome = &out
}

func captureRead[T any](c *captureSession, title, source string, ref core.ResourceRef, query string, read func(context.Context) (T, error)) (T, core.Observation) {
	var zero T
	observation := core.Observation{Title: title, Source: source, Ref: ref, Query: query, Format: "json", State: "unavailable"}
	if c.ctx.Err() != nil {
		observation.CapturedAt = time.Now().UTC()
		observation.Errors = []string{"Read skipped: investigation canceled or its time budget expired"}
		return zero, observation
	}
	limit := c.maxReads
	if limit <= 0 {
		limit = crashLoopMaxReads
	}
	if c.reads >= limit {
		observation.CapturedAt = time.Now().UTC()
		observation.Errors = []string{"Read skipped: investigation API operation budget exhausted"}
		return zero, observation
	}
	c.reads++
	if c.onEvent != nil {
		c.onEvent(title)
	}
	ctx, cancel := context.WithTimeout(c.ctx, readTimeout)
	defer cancel()
	value, err := read(ctx)
	observation.CapturedAt = time.Now().UTC()
	if err != nil {
		observation.Errors = failure("collect_investigation", err).Errors
		return zero, observation
	}
	observation.State = "captured"
	return value, observation
}

func (c *captureSession) addRedactStats(stats redact.Stats) {
	c.caseData.Redactions.Add(core.RedactionStats{
		SecretsRedacted:       stats.SecretsRedacted,
		SensitiveKeysRedacted: stats.SensitiveKeysRedacted,
		ControlsStripped:      stats.ControlsStripped,
		Truncations:           stats.Truncations,
	})
}

func (c *captureSession) limit(message string) {
	var stats redact.Stats
	message, stats = redact.TextWithStats(message, 1000)
	c.addRedactStats(stats)
	c.appendLimitation(message)
}

func (c *captureSession) appendLimitation(message string) {
	for _, existing := range c.caseData.Limitations {
		if existing == message {
			return
		}
	}
	c.caseData.Limitations = append(c.caseData.Limitations, message)
}

func (c *captureSession) add(observation core.Observation) core.EvidenceCitation {
	var stats redact.Stats
	observation.Title, stats = redact.TextWithStats(observation.Title, 200)
	c.addRedactStats(stats)
	observation.Query, stats = redact.TextWithStats(observation.Query, 1000)
	c.addRedactStats(stats)
	for n, note := range observation.Notes {
		observation.Notes[n], stats = redact.TextWithStats(note, 1000)
		c.addRedactStats(stats)
	}
	for n, message := range observation.Errors {
		observation.Errors[n], stats = redact.TextWithStats(message, 1000)
		c.addRedactStats(stats)
		// Both Title and Errors[n] were just redacted and counted above; bound the
		// combined limitation line without double-counting truncations.
		c.appendLimitation(redact.Text(observation.Title+": "+observation.Errors[n], 1000))
	}
	return c.caseData.AddObservation(observation)
}

func (c *captureSession) gap(title, source string, ref core.ResourceRef, query, message string) core.EvidenceCitation {
	return c.add(core.Observation{
		Title: title, Source: source, Ref: ref, Query: query,
		State: "unavailable", Format: "json", Errors: []string{message},
	})
}

func (c *captureSession) changed(observation core.Observation, expectedUID, observedUID, message string) {
	observation.State = "changed"
	observation.Errors = []string{message}
	observation.Payload = c.json(map[string]any{"expected_uid": expectedUID, "observed_uid": observedUID, "replaced": true}, &observation)
	c.add(observation)
}

func (c *captureSession) json(value any, observation *core.Observation) string {
	encoded, err := json.Marshal(value)
	if err == nil && len(encoded) <= observationByteLimit {
		return string(encoded)
	}
	return c.omit(observation)
}

func (c *captureSession) omit(observation *core.Observation) string {
	observation.State = "sampled"
	observation.Notes = append(observation.Notes, "Structured data exceeded the 64 KiB observation limit or could not be encoded; payload omitted")
	return `{"omitted":true,"reason":"Structured evidence exceeded the capture limit"}`
}

// page preserves the inspected totals even when only a prefix of the projected
// rows fits. A non-nil empty slice means the aggregate itself survived.
func (c *captureSession) page(o *core.Observation, key string, rows []core.Resource, total int, more bool, fields map[string]any) []core.Resource {
	o.State = "sampled"
	if rows == nil {
		rows = []core.Resource{}
	}
	if more {
		fields["more_pages"] = true
		// Standalone citations carry observation metadata, not the full page.
		o.Notes = append(o.Notes, core.MorePagesNote)
	}
	// Ranked samples count statuses before selecting rows. Other pages
	// project every inspected row before the byte limit is applied.
	missingStatuses, counted := fields["missing_container_statuses"].(int)
	for _, r := range rows {
		truncated, missing := core.ResourceDetailGaps(r.Details)
		if truncated {
			fields["details_truncated"] = true
		}
		if !counted {
			missingStatuses += missing
		}
	}
	if missingStatuses > 0 {
		fields["missing_container_statuses"] = missingStatuses
	} else {
		delete(fields, "missing_container_statuses")
	}
	encode := func(n int) ([]byte, error) {
		fields[key] = rows[:n]
		fields["truncated"] = more || n < total || fields["details_truncated"] == true
		if _, counts := fields["fetched_count"]; counts || n < total {
			fields["retained_count"] = n
			fields["omitted_count"] = total - n
		}
		return json.Marshal(fields)
	}
	n := len(rows)
	encoded, err := encode(n)
	if err != nil || len(encoded) > observationByteLimit {
		if err == nil {
			fields["byte_limit"] = observationByteLimit
		}
		var ok bool
		n, encoded, ok = core.FitEncodedPrefix(n-1, encode, observationByteLimit)
		if !ok {
			o.Payload = c.omit(o)
			return nil
		}
	}
	o.Payload = string(encoded)
	return rows[:n:n]
}

func (c *captureSession) resourceWithStats(observation core.Observation, resource core.Resource, stats redact.Stats) (core.EvidenceCitation, core.Resource) {
	c.addRedactStats(stats)
	return c.resource(observation, resource)
}

func (c *captureSession) resource(observation core.Observation, resource core.Resource) (core.EvidenceCitation, core.Resource) {
	observation.Ref = resource.Ref
	observation.Notes = append(observation.Notes, "Sanitized field subset; environment values, commands, arbitrary annotations, and Secret contents are excluded")
	if encoded, err := json.Marshal(resource); err == nil && len(encoded) <= observationByteLimit {
		observation.Payload = string(encoded)
	} else {
		// Bound the browser copy as well as the serialized observation. Keeping a
		// large Details map here would bypass the evidence payload limit.
		details := map[string]any{"omitted": true, "reason": "Sanitized resource details exceeded the 64 KiB capture limit"}
		if totals, ok := resource.Details["container_status"]; ok {
			details["container_status"] = totals
		}
		resource.Details = details
		observation.State = "sampled"
		observation.Notes = append(observation.Notes, "Resource details exceeded the capture limit; only identity, status, summary and available counts were retained")
		observation.Payload = c.json(resource, &observation)
		if retained, _ := observation.RetainedEvidence(); retained == nil {
			return c.add(observation), core.Resource{}
		}
	}
	c.addResource(resource)
	return c.add(observation), resource
}

func (c *captureSession) addResource(resource core.Resource) {
	for _, existing := range c.caseData.Resources {
		if existing.Ref.Key() == resource.Ref.Key() {
			return
		}
	}
	c.caseData.Resources = append(c.caseData.Resources, resource)
}

// objectEvents captures one bounded, UID-filtered Event page for an object.
// For cluster-scoped objects such as Nodes, pass namespace="".
func (c *captureSession) objectEvents(title string, ref core.ResourceRef, namespace string, uid types.UID) {
	selector := fields.OneTermEqualSelector("involvedObject.uid", string(uid)).String()
	query := fmt.Sprintf("LIST events namespace=%s field_selector=%s limit=%d", namespace, selector, crashLoopEventLimit)
	list, observation := captureRead(c, title, "kubernetes/events", ref, query, func(ctx context.Context) (*corev1.EventList, error) {
		return c.backend.client.CoreV1().Events(namespace).List(ctx, metav1.ListOptions{FieldSelector: selector, Limit: crashLoopEventLimit})
	})
	if list == nil {
		c.add(observation)
		return
	}
	events := []core.Resource{}
	skipped := 0
	warnings := 0
	for _, event := range list.Items[:min(len(list.Items), crashLoopEventLimit)] {
		if event.InvolvedObject.UID != uid ||
			(namespace != "" && (event.Namespace != namespace || (event.InvolvedObject.Namespace != "" && event.InvolvedObject.Namespace != namespace))) {
			skipped++
			continue
		}
		resource, resStats := eventResourceWithStats(&event)
		c.addRedactStats(resStats)
		if validRef(resource.Ref) {
			events = append(events, resource)
			if strings.EqualFold(resource.Status, "Warning") {
				warnings++
			}
		}
	}
	truncated := list.Continue != "" || len(list.Items) > crashLoopEventLimit
	observation.ResourceVersion = list.ResourceVersion
	observation.Notes = append(observation.Notes, "Events are a best-effort bounded page with limited retention; an empty sample does not prove no failure occurred")
	if skipped > 0 {
		observation.Notes = append(observation.Notes, "Events with unrelated UID or namespace were discarded")
	}
	c.page(&observation, "events", events, len(events), truncated, map[string]any{
		"matched_count": len(events), "warning_count": warnings, "selector": selector,
	})
	c.add(observation)
}

func (c *captureSession) owners(meta metav1.ObjectMeta, child core.ResourceRef, allowReplica bool) {
	controllers := []metav1.OwnerReference{}
	for _, owner := range meta.OwnerReferences {
		if owner.Controller != nil && *owner.Controller {
			controllers = append(controllers, owner)
		}
	}
	if len(controllers) != 1 {
		message := "No controller owner is recorded; this may be a standalone pod or ReplicaSet"
		if len(controllers) > 1 {
			message = "Multiple controller owners are recorded; owner traversal was skipped because it is ambiguous"
		}
		c.gap("Workload owner", "kubernetes/owners", child, "Follow controller ownerReference UID", message)
		return
	}
	owner := controllers[0]
	if owner.UID == "" || len(validation.IsDNS1123Subdomain(owner.Name)) != 0 || (owner.APIVersion != "apps/v1" && owner.APIVersion != "batch/v1") {
		c.gap("Workload owner", "kubernetes/owners", child, "Follow controller ownerReference UID", "Controller owner identity or API version is unsupported; no owner read was attempted")
		return
	}
	ref := core.ResourceRef{Namespace: child.Namespace, Name: owner.Name, UID: string(owner.UID)}
	query := fmt.Sprintf("GET owner namespace=%s name=%s expected_uid=%s", ref.Namespace, ref.Name, ref.UID)
	switch owner.APIVersion + "/" + owner.Kind {
	case "apps/v1/ReplicaSet":
		if !allowReplica {
			c.gap("Workload owner", "kubernetes/owners", child, query, "Unexpected nested ReplicaSet owner; traversal stopped")
			return
		}
		ref.Kind = "replicasets"
		obj, observation := captureRead(c, "ReplicaSet owner", "kubernetes/replicasets", ref, query, func(ctx context.Context) (*appsv1.ReplicaSet, error) {
			return c.backend.client.AppsV1().ReplicaSets(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			c.limit("Deployment traversal was skipped because the ReplicaSet owner could not be read")
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "ReplicaSet owner identity differs from the captured Pod ownerReference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := replicaSetResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
		c.owners(obj.ObjectMeta, ref, false)
	case "apps/v1/Deployment":
		ref.Kind = "deployments"
		obj, observation := captureRead(c, "Deployment owner", "kubernetes/deployments", ref, query, func(ctx context.Context) (*appsv1.Deployment, error) {
			return c.backend.client.AppsV1().Deployments(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "Deployment owner identity differs from the captured controller reference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := deploymentResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
	case "apps/v1/StatefulSet":
		ref.Kind = "statefulsets"
		obj, observation := captureRead(c, "StatefulSet owner", "kubernetes/statefulsets", ref, query, func(ctx context.Context) (*appsv1.StatefulSet, error) {
			return c.backend.client.AppsV1().StatefulSets(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "StatefulSet owner identity differs from the captured controller reference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := statefulSetResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
	case "apps/v1/DaemonSet":
		ref.Kind = "daemonsets"
		obj, observation := captureRead(c, "DaemonSet owner", "kubernetes/daemonsets", ref, query, func(ctx context.Context) (*appsv1.DaemonSet, error) {
			return c.backend.client.AppsV1().DaemonSets(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "DaemonSet owner identity differs from the captured controller reference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := daemonSetResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
	case "batch/v1/Job":
		ref.Kind = "jobs"
		obj, observation := captureRead(c, "Job owner", "kubernetes/jobs", ref, query, func(ctx context.Context) (*batchv1.Job, error) {
			return c.backend.client.BatchV1().Jobs(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "Job owner identity differs from the captured controller reference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := jobResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
		// Optionally follow CronJob owner if present.
		for _, cjOwner := range obj.OwnerReferences {
			if cjOwner.Controller != nil && *cjOwner.Controller && cjOwner.APIVersion == "batch/v1" && cjOwner.Kind == "CronJob" {
				c.owners(obj.ObjectMeta, ref, false)
				break
			}
		}
	case "batch/v1/CronJob":
		ref.Kind = "cronjobs"
		obj, observation := captureRead(c, "CronJob owner", "kubernetes/cronjobs", ref, query, func(ctx context.Context) (*batchv1.CronJob, error) {
			return c.backend.client.BatchV1().CronJobs(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		})
		if obj == nil {
			c.add(observation)
			return
		}
		if obj.UID != owner.UID || obj.Name != ref.Name || obj.Namespace != ref.Namespace {
			c.changed(observation, ref.UID, string(obj.UID), "CronJob owner identity differs from the captured controller reference; traversal stopped")
			return
		}
		observation.ResourceVersion = obj.ResourceVersion
		res, stats := cronJobResourceWithStats(obj)
		c.resourceWithStats(observation, res, stats)
	default:
		cleanKind, kindStats := redact.TextWithStats(owner.Kind, 80)
		c.addRedactStats(kindStats)
		c.gap("Workload owner", "kubernetes/owners", child, query, "Controller owner kind "+cleanKind+" is not collected in this version")
	}
}

func isOwnedByUID(meta metav1.ObjectMeta, ownerUID types.UID) bool {
	for _, ref := range meta.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.UID == ownerUID {
			return true
		}
	}
	return false
}
