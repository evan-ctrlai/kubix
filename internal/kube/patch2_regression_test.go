package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func assertAllRenderedCitationsResolve(t *testing.T, inv *core.Investigation, text string) {
	t.Helper()
	re := regexp.MustCompile(`\[(E\d+)\]`)
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if _, _, ok := inv.ResolveCitation(m[1]); !ok {
			t.Fatalf("unresolved citation [%s] in:\n%s", m[1], text)
		}
	}
}

func healthyServiceFixture() (*corev1.Service, *corev1.Pod, *discoveryv1.EndpointSlice) {
	readyTrue := true
	baseSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "orders", Namespace: "apps", UID: "svc-1", ResourceVersion: "1"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.96.0.10",
			Selector:  map[string]string{"app": "orders"},
			Ports:     []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("http-port")}},
		},
	}
	healthyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-0", Namespace: "apps", UID: "pod-1", Labels: map[string]string{"app": "orders"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx", Ports: []corev1.ContainerPort{{Name: "http-port", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}}}}},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
		},
	}
	port8080 := int32(8080)
	protoTCP := corev1.ProtocolTCP
	healthySlice := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "orders-abc", Namespace: "apps", UID: "es-1", Labels: map[string]string{discoveryv1.LabelServiceName: "orders"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Port: &port8080, Protocol: &protoTCP}},
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue}}},
	}
	return baseSvc, healthyPod, healthySlice
}

func TestServiceTargetPortEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		regular, init, ports int
		oneShot, udp, absent bool
		mismatch, clipped    bool
	}{
		{name: "native sidecar", regular: 1, init: 1, ports: 1},
		{name: "one-shot init", regular: 1, init: 1, ports: 1, oneShot: true, mismatch: true},
		{name: "sidecar protocol mismatch", regular: 1, init: 1, ports: 1, udp: true, mismatch: true},
		{name: "regular protocol mismatch", regular: 1, ports: 1, udp: true, mismatch: true},
		{name: "missing name", regular: 1, ports: 1, absent: true, mismatch: true},
		{name: "last visible declaration", regular: 20, init: 10, ports: 20},
		{name: "sidecar port cap", regular: 1, init: 1, ports: 21, clipped: true},
		{name: "regular group cap", regular: 21, ports: 1, clipped: true},
		{name: "init group cap", regular: 1, init: 21, ports: 1, clipped: true},
		{name: "combined cap", regular: 20, init: 11, ports: 1, clipped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, pod, slice := healthyServiceFixture()
			containers := func(n int, prefix string) ([]corev1.Container, []corev1.ContainerStatus) {
				specs, states := make([]corev1.Container, n), make([]corev1.ContainerStatus, n)
				for i := range n {
					specs[i].Name = fmt.Sprintf("%s-%d", prefix, i)
					states[i] = corev1.ContainerStatus{Name: specs[i].Name, Ready: true}
				}
				return specs, states
			}
			pod.Spec.Containers, pod.Status.ContainerStatuses = containers(tc.regular, "app")
			pod.Spec.InitContainers, pod.Status.InitContainerStatuses = containers(tc.init, "init")
			target := &pod.Spec.Containers[tc.regular-1]
			if tc.init > 0 {
				target = &pod.Spec.InitContainers[tc.init-1]
				if !tc.oneShot {
					target.RestartPolicy = ptr(corev1.ContainerRestartPolicyAlways)
				}
			}
			for i := range tc.ports {
				target.Ports = append(target.Ports, corev1.ContainerPort{ContainerPort: int32(8081 - tc.ports + i), Protocol: corev1.ProtocolTCP})
			}
			if !tc.absent {
				target.Ports[tc.ports-1].Name = "http-port"
			}
			if tc.udp {
				target.Ports[tc.ports-1].Protocol = corev1.ProtocolUDP
			}
			api := fake.NewClientset(svc, pod, slice)
			inv := NewWithClient(api, "test", "apps").CollectInvestigation(t.Context(), resourceRef("services", svc.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			page := findObservation(t, b.Investigation, "Selector-matched Pods")
			analysis := findObservation(t, b.Investigation, "Service routing analysis")
			md := bundle.RenderMarkdown(b, false)
			mismatch, _ := core.JSONPointerValue(analysis.Payload, "/port_mismatches/0/target_port")
			if (mismatch == "http-port") != tc.mismatch || strings.Contains(md, "not declared") != tc.mismatch {
				t.Errorf("wrong target port conclusion: %s\n%s", analysis.Payload, b.SummaryMarkdown)
			}
			if !inv.Outcome.Usable || (inv.Outcome.Status == core.StatusPartial) != tc.clipped ||
				strings.Contains(md, "Target ports could not be checked") != tc.clipped || strings.Contains(analysis.Payload, "not declared") != tc.mismatch {
				t.Errorf("outcome=%+v analysis=%s", inv.Outcome, analysis.Payload)
			}
			coverage, _ := core.JSONPointerValue(analysis.Payload, "/pods_coverage")
			truncated, _ := core.JSONPointerValue(page.Payload, "/truncated")
			if coverage != "complete" || truncated != tc.clipped || !strings.Contains(md, "1 selector-matched Pod(s)") ||
				!strings.Contains(md, "1 Ready") || !strings.Contains(md, "1/1 effectively ready") {
				t.Errorf("API coverage=%v truncated=%v\n%s", coverage, truncated, b.SummaryMarkdown)
			}
			if tc.init > 0 && !tc.oneShot && !tc.clipped {
				policy, _ := core.JSONPointerValue(page.Payload, fmt.Sprintf("/pods/0/details/containers/%d/restart_policy", tc.regular+tc.init-1))
				if policy != "Always" {
					t.Errorf("missing native sidecar restart policy in Pod evidence")
				}
			}
			assertAllRenderedCitationsResolve(t, b.Investigation, md)
		})
	}
	t.Run("untrusted port names and protocols", func(t *testing.T) {
		svc, pod, slice := healthyServiceFixture()
		svc.Spec.Ports[0].TargetPort = intstr.FromString("token=target-canary")
		svc.Spec.Ports[0].Protocol = "password=protocol-canary"
		api := fake.NewClientset(svc, pod, slice)
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(t.Context(), resourceRef("services", svc.ObjectMeta), "", nil)
		analysis := findObservation(t, inv, "Service routing analysis")
		if strings.Contains(analysis.Payload, "canary") || !strings.Contains(analysis.Payload, "not declared") {
			t.Errorf("unsafe or missing port comparison: %s", analysis.Payload)
		}
	})
}

func TestR02ServiceCoverageAndUnreadableSources(t *testing.T) {
	baseSvc, healthyPod, healthySlice := healthyServiceFixture()

	for _, tc := range []struct {
		kind, title, ready, derived string
		items, endpoints            int
	}{
		{"pods", "Selector-matched Pods", "ready_count", "ready_pods", 18, 0},
		{"endpointslices", "Service EndpointSlices", "ready_endpoints", "ready_endpoints", 18, 25},
		{"endpointslices", "Service EndpointSlices", "ready_endpoints", "ready_endpoints", 1, 150},
	} {
		t.Run(fmt.Sprintf("retention %d %s", tc.items, tc.kind), func(t *testing.T) {
			objects := []runtime.Object{baseSvc}
			var projected []core.Resource
			if tc.kind == "pods" {
				objects = append(objects, healthySlice)
				for i := range tc.items {
					p := healthyPod.DeepCopy()
					p.Name = fmt.Sprintf("orders-%02d", i)
					p.UID = types.UID(p.Name)
					p.Status.Message = strings.Repeat("x", 1900)
					p.Status.Conditions[0].Message = p.Status.Message
					p.Spec.Containers[0].Ports[0].Name = "metrics"
					objects = append(objects, p)
					projected = append(projected, podResource(p))
				}
			} else {
				objects = append(objects, healthyPod)
				for i := range tc.items {
					s := healthySlice.DeepCopy()
					s.Name = fmt.Sprintf("orders-es-%02d", i)
					s.UID = types.UID(s.Name)
					s.Endpoints = nil
					for j := range tc.endpoints {
						ep := healthySlice.Endpoints[0]
						ep.Addresses = []string{fmt.Sprintf("10.0.%d.%d", i, j+1)}
						ep.TargetRef = &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: fmt.Sprintf("orders-backend-worker-deployment-%02d-%02d", i, j)}
						s.Endpoints = append(s.Endpoints, ep)
					}
					objects = append(objects, s)
					projected = append(projected, endpointSliceResource(s))
				}
			}
			raw, err := json.Marshal(projected)
			if err != nil || (len(raw) > observationByteLimit) != (tc.items > 1) {
				t.Fatalf("unexpected projected array size %d: %v", len(raw), err)
			}
			inv := NewWithClient(fake.NewClientset(objects...), "test", "apps").CollectInvestigation(context.Background(), resourceRef("services", baseSvc.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			source := findObservation(t, b.Investigation, tc.title)
			analysis := findObservation(t, b.Investigation, "Service routing analysis")
			var page map[string]any
			if err := json.Unmarshal([]byte(source.Payload), &page); err != nil {
				t.Fatal(err)
			}
			id, _ := core.JSONPointerValue(analysis.Payload, "/source_observations/"+tc.kind)
			want := float64(tc.items * max(1, tc.endpoints))
			count, _ := core.JSONPointerValue(analysis.Payload, "/"+tc.derived)
			if id != source.ID || page[tc.ready] != want || count != want || len(source.Payload) > observationByteLimit {
				t.Fatalf("source %v (%d -> %d bytes): ready=%v, derived=%v, want %v", id, len(raw), len(source.Payload), page[tc.ready], count, want)
			}
			if inv.Outcome == nil || inv.Outcome.Status != core.StatusPartial || !inv.Outcome.Usable || len(inv.Outcome.Gaps) == 0 {
				t.Fatalf("detail loss must produce a usable partial: %+v", inv.Outcome)
			}
			coverage, _ := core.JSONPointerValue(analysis.Payload, "/"+tc.kind+"_coverage")
			if coverage != "complete" || page["coverage"] != coverage || strings.Contains(analysis.Payload, "unseen Pods") {
				t.Fatalf("local loss misreported as API pagination: %s", analysis.Payload)
			}
			if tc.kind == "pods" {
				healthy, _ := core.JSONPointerValue(analysis.Payload, "/healthy")
				if healthy != false || strings.Contains(analysis.Payload, "not declared") {
					t.Fatalf("claimed port status without retained Pod details: %s", analysis.Payload)
				}
			}
			retained, ok := page[tc.kind].([]any)
			if !ok || len(inv.Resources) != len(retained)+2 {
				t.Fatalf("browser and retained details differ: %d resources for %d retained rows", len(inv.Resources), len(retained))
			}
			if tc.items > 1 && (len(retained) >= tc.items || page["omitted_count"] != float64(tc.items-len(retained))) {
				t.Fatalf("expected local truncation, retained=%d omitted=%v", len(retained), page["omitted_count"])
			}
			for _, c := range b.Investigation.Citations {
				if c.ObservationID == source.ID && c.JSONPointer == "/"+tc.ready && strings.Contains(b.SummaryMarkdown, "["+c.ID+"]") {
					return
				}
			}
			t.Fatalf("missing cited source aggregate /%s in %s", tc.ready, b.SummaryMarkdown)
		})
	}

	for _, source := range []string{"Service snapshot", "Selector-matched Pods"} {
		t.Run("omitted port on "+source, func(t *testing.T) {
			svc, pod := baseSvc.DeepCopy(), healthyPod.DeepCopy()
			var ports []corev1.ContainerPort
			for i := range 20 {
				name := fmt.Sprintf("alt-%d", i)
				if source == "Service snapshot" {
					sp := baseSvc.Spec.Ports[0]
					sp.Name, sp.Port = name, int32(1000+i)
					svc.Spec.Ports = append(svc.Spec.Ports, sp)
				} else {
					ports = append(ports, corev1.ContainerPort{Name: name, ContainerPort: int32(1000 + i)})
				}
			}
			if source == "Service snapshot" {
				svc.Spec.Ports[20].TargetPort = intstr.FromString("absent")
			} else {
				pod.Spec.Containers[0].Ports = append(ports, pod.Spec.Containers[0].Ports...)
			}
			inv := NewWithClient(fake.NewClientset(svc, pod, healthySlice), "test", "apps").CollectInvestigation(context.Background(), resourceRef("services", svc.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			analysis := findObservation(t, inv, "Service routing analysis")
			if inv.Outcome.Status != core.StatusPartial || !strings.Contains(strings.Join(inv.Outcome.Gaps, " "), source) ||
				bundle.IsHealthyCapture(inv) || strings.Contains(analysis.Payload, "not declared") || !strings.Contains(b.SummaryMarkdown, "Target ports could not be checked") {
				t.Fatalf("unsupported routing conclusion: %+v\n%s", inv.Outcome, b.SummaryMarkdown)
			}
			if !strings.Contains(b.SummaryMarkdown, "1/1 effectively ready") || !strings.Contains(b.SummaryMarkdown, "1 Ready") || strings.Contains(analysis.Payload, `"sampled"`) {
				t.Fatalf("port loss changed API coverage or lost readiness:\n%s", b.SummaryMarkdown)
			}
		})
	}

	t.Run("full pages without continuation still have complete API coverage", func(t *testing.T) {
		objects := []runtime.Object{baseSvc}
		for i := range 30 {
			p, s := healthyPod.DeepCopy(), healthySlice.DeepCopy()
			p.Name, s.Name = fmt.Sprintf("orders-%02d", i), fmt.Sprintf("orders-es-%02d", i)
			p.UID, s.UID = types.UID(p.Name), types.UID(s.Name)
			s.Endpoints[0].Addresses[0] = fmt.Sprintf("10.0.0.%d", i+1)
			objects = append(objects, p, s)
		}
		inv := NewWithClient(fake.NewClientset(objects...), "test", "apps").CollectInvestigation(context.Background(), resourceRef("services", baseSvc.ObjectMeta), "", nil)
		analysis := findObservation(t, inv, "Service routing analysis")
		for _, kind := range []string{"pods", "endpointslices"} {
			if coverage, _ := core.JSONPointerValue(analysis.Payload, "/"+kind+"_coverage"); coverage != "complete" || inv.Outcome.Status != core.StatusCompleted {
				t.Fatalf("full page without continuation: %s=%v, outcome=%+v", kind, coverage, inv.Outcome)
			}
		}
	})

	t.Run("complete empty emits supported zeros with complete coverage", func(t *testing.T) {
		api := fake.NewClientset(baseSvc)
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		if err := json.Unmarshal([]byte(analysis.Payload), &payload); err != nil {
			t.Fatal(err)
		}
		if payload["endpointslices_coverage"] != "complete" || payload["pods_coverage"] != "complete" {
			t.Fatalf("expected complete coverage for both sources, got %+v", payload)
		}
		if payload["total_endpoints"] != float64(0) || payload["ready_endpoints"] != float64(0) || payload["matched_pods"] != float64(0) {
			t.Fatalf("expected observed zeros on complete empty reads, got %+v", payload)
		}
		if _, ok := payload["source_observations"].(map[string]any); !ok {
			t.Fatalf("missing source_observations traceability: %+v", payload)
		}
		md := bundle.RenderMarkdown(b, false)
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("denied EndpointSlices LIST omits endpoint counts and retains Pod facts", func(t *testing.T) {
		api := fake.NewClientset(baseSvc, healthyPod)
		api.PrependReactor("list", "endpointslices", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "", errors.New("denied"))
		})
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["endpointslices_coverage"] != "unavailable" || payload["pods_coverage"] != "complete" {
			t.Fatalf("wrong coverage on denied slices: %+v", payload)
		}
		if _, exists := payload["total_endpoints"]; exists {
			t.Fatalf("denied slices must omit total_endpoints: %+v", payload)
		}
		if _, exists := payload["ready_endpoints"]; exists {
			t.Fatalf("denied slices must omit ready_endpoints: %+v", payload)
		}
		if payload["matched_pods"] != float64(1) || payload["ready_pods"] != float64(1) {
			t.Fatalf("independent Pod facts lost: %+v", payload)
		}
		for _, cit := range b.Investigation.Citations {
			if cit.JSONPointer == "/ready_endpoints" || cit.JSONPointer == "/total_endpoints" {
				t.Fatalf("denied slices produced unsupported endpoint citation: %+v", cit)
			}
		}
		md := bundle.RenderMarkdown(b, false)
		if strings.Contains(md, "0/0 ready") || strings.Contains(md, "0/0 effectively ready") {
			t.Fatalf("denied slices rendered 0/0 ready endpoints:\n%s", md)
		}
		if !strings.Contains(md, "1 matched") && !strings.Contains(md, "1 Ready") {
			t.Fatalf("denied slices dropped independent Pod facts:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("denied Pods LIST omits pod counts and retains EndpointSlice facts", func(t *testing.T) {
		api := fake.NewClientset(baseSvc, healthySlice)
		api.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("denied"))
		})
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["pods_coverage"] != "unavailable" || payload["endpointslices_coverage"] != "complete" {
			t.Fatalf("wrong coverage on denied pods: %+v", payload)
		}
		if _, exists := payload["matched_pods"]; exists {
			t.Fatalf("denied pods must omit matched_pods: %+v", payload)
		}
		if _, exists := payload["ready_pods"]; exists {
			t.Fatalf("denied pods must omit ready_pods: %+v", payload)
		}
		if payload["total_endpoints"] != float64(1) || payload["ready_endpoints"] != float64(1) {
			t.Fatalf("independent EndpointSlice facts lost: %+v", payload)
		}
		md := bundle.RenderMarkdown(b, false)
		if strings.Contains(md, "0 selector-matched") {
			t.Fatalf("denied pods rendered 0 selector-matched:\n%s", md)
		}
		if !strings.Contains(md, "1/1") {
			t.Fatalf("denied pods dropped independent EndpointSlice facts:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("timeout on EndpointSlices LIST is unavailable not empty", func(t *testing.T) {
		api := fake.NewClientset(baseSvc, healthyPod)
		api.PrependReactor("list", "endpointslices", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, context.DeadlineExceeded
		})
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["endpointslices_coverage"] != "unavailable" {
			t.Fatalf("timeout must set unavailable coverage, got %+v", payload)
		}
		if _, exists := payload["total_endpoints"]; exists {
			t.Fatalf("timeout must omit total_endpoints: %+v", payload)
		}
	})

	t.Run("selectorless service marks pods inapplicable and omits selector-matched counts", func(t *testing.T) {
		noSelSvc := baseSvc.DeepCopy()
		noSelSvc.Spec.Selector = nil
		api := fake.NewClientset(noSelSvc, healthySlice)
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["pods_coverage"] != "inapplicable" {
			t.Fatalf("selectorless service expected pods_coverage=inapplicable, got %+v", payload)
		}
		if _, exists := payload["matched_pods"]; exists {
			t.Fatalf("selectorless service must omit matched_pods: %+v", payload)
		}
		md := bundle.RenderMarkdown(b, false)
		if strings.Contains(md, "0 selector-matched") {
			t.Fatalf("selectorless service implied zero-match selector:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("continuation token limits named-port mismatch claim to inspected sample", func(t *testing.T) {
		mismatchPod := healthyPod.DeepCopy()
		mismatchPod.Spec.Containers[0].Ports = []corev1.ContainerPort{{Name: "metrics", ContainerPort: 9090}}
		api := fake.NewClientset(baseSvc, healthySlice)
		api.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, &corev1.PodList{
				ListMeta: metav1.ListMeta{ResourceVersion: "2", Continue: "next-page-token"},
				Items:    []corev1.Pod{*mismatchPod},
			}, nil
		})
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["pods_coverage"] != "sampled" {
			t.Fatalf("continued pod list expected pods_coverage=sampled, got %+v", payload)
		}
		if inv.Outcome == nil || inv.Outcome.Status != core.StatusPartial || len(inv.Outcome.Gaps) == 0 {
			t.Fatalf("continued pod list missing a coverage gap: %+v", inv.Outcome)
		}
		md := bundle.RenderMarkdown(b, false)
		if !strings.Contains(strings.ToLower(md), "sample") {
			t.Fatalf("continued pod mismatch claim not scoped to sample:\n%s", md)
		}
		if strings.Contains(md, "not declared on any matching Pod container.") {
			t.Fatalf("continued pod list made an unbounded absence claim:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})
}

func TestR07EndpointSliceDeduplicationAndReadinessSemantics(t *testing.T) {
	bTrue, bFalse := true, false
	p80, p443, p53 := int32(80), int32(443), int32(53)
	tcp, udp := corev1.ProtocolTCP, corev1.ProtocolUDP

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps", UID: "svc-api"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.96.0.99",
			Ports:     []corev1.ServicePort{{Name: "http", Port: 80, Protocol: tcp, TargetPort: intstr.FromInt32(80)}},
		},
	}

	t.Run("true, false, and unset preserve raw state and treat unset as effectively ready", func(t *testing.T) {
		slice := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-1", Namespace: "apps", UID: "es-1", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}},
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bTrue}},
				{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: &bFalse}},
				{Addresses: []string{"10.0.0.3"}, Conditions: discoveryv1.EndpointConditions{Ready: nil}}, // unset => effectively ready!
			},
		}
		inv := NewWithClient(fake.NewClientset(svc, slice), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "api", UID: "svc-api"}, "", nil)
		analysis := findObservation(t, inv, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["total_endpoints"] != float64(3) || payload["ready_endpoints"] != float64(2) {
			t.Fatalf("expected 2/3 effectively ready (true + unset), got %+v", payload)
		}
		if payload["raw_ready_true"] != float64(1) || payload["raw_ready_false"] != float64(1) || payload["raw_ready_unset"] != float64(1) {
			t.Fatalf("raw condition counts not preserved separately: %+v", payload)
		}
	})

	t.Run("identical duplicates across slices are deduplicated while distinct ports/protocols stay separate", func(t *testing.T) {
		sliceA := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-a", Namespace: "apps", UID: "es-a", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}, {Port: &p443, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bTrue}}},
		}
		sliceB := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-b", Namespace: "apps", UID: "es-b", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}, {Port: &p53, Protocol: &udp}, {Port: &p53, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bTrue}}},
		}
		// Distinct tuples for 10.0.0.1: 80/TCP (dup across A & B), 443/TCP, 53/UDP, 53/TCP => 4 distinct, 1 deduped!
		inv := NewWithClient(fake.NewClientset(svc, sliceA, sliceB), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "api", UID: "svc-api"}, "", nil)
		analysis := findObservation(t, inv, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["total_endpoints"] != float64(4) || payload["ready_endpoints"] != float64(4) {
			t.Fatalf("expected 4 distinct ready endpoints across ports/protocols, got %+v", payload)
		}
		if payload["duplicate_endpoints_deduplicated"] != float64(1) {
			t.Fatalf("expected 1 deduplicated duplicate, got %+v", payload)
		}
	})

	t.Run("conflicting duplicate states are order-independent and surface uncertainty", func(t *testing.T) {
		sliceReady := discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-1", Namespace: "apps", UID: "es-1", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bTrue}}},
		}
		sliceNotReady := discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-2", Namespace: "apps", UID: "es-2", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bFalse}}},
		}
		runOrder := func(items []discoveryv1.EndpointSlice) map[string]any {
			api := fake.NewClientset(svc)
			api.PrependReactor("list", "endpointslices", func(action ktesting.Action) (bool, runtime.Object, error) {
				return true, &discoveryv1.EndpointSliceList{Items: items}, nil
			})
			inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "api", UID: "svc-api"}, "", nil)
			analysis := findObservation(t, inv, "Service routing analysis")
			var payload map[string]any
			_ = json.Unmarshal([]byte(analysis.Payload), &payload)
			return payload
		}
		p1 := runOrder([]discoveryv1.EndpointSlice{sliceReady, sliceNotReady})
		p2 := runOrder([]discoveryv1.EndpointSlice{sliceNotReady, sliceReady})
		if p1["total_endpoints"] != float64(1) || p1["ready_endpoints"] != float64(0) || p1["conflicting_duplicate_endpoints"] != float64(1) || p1["healthy"] != false {
			t.Fatalf("conflicting duplicates not handled conservatively: %+v", p1)
		}
		if p1["total_endpoints"] != p2["total_endpoints"] || p1["ready_endpoints"] != p2["ready_endpoints"] || p1["conflicting_duplicate_endpoints"] != p2["conflicting_duplicate_endpoints"] {
			t.Fatalf("conflicting duplicates were order-dependent: %+v vs %+v", p1, p2)
		}
		// Unset vs false conflict must also be deterministic in both orders.
		sliceUnset := sliceReady
		sliceUnset.Endpoints = []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: nil}}}
		u1 := runOrder([]discoveryv1.EndpointSlice{sliceUnset, sliceNotReady})
		u2 := runOrder([]discoveryv1.EndpointSlice{sliceNotReady, sliceUnset})
		if u1["conflicting_duplicate_endpoints"] != float64(1) || u1["ready_endpoints"] != float64(0) || u1["conflicting_duplicate_endpoints"] != u2["conflicting_duplicate_endpoints"] {
			t.Fatalf("unset vs false conflict failed determinism: %+v vs %+v", u1, u2)
		}
	})

	t.Run("distinct address families stay separate and published readiness does not claim end-to-end connectivity", func(t *testing.T) {
		v4 := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-v4", Namespace: "apps", UID: "es-v4", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &bTrue}}},
		}
		v6 := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "api-v6", Namespace: "apps", UID: "es-v6", Labels: map[string]string{discoveryv1.LabelServiceName: "api"}},
			AddressType: discoveryv1.AddressTypeIPv6,
			Ports:       []discoveryv1.EndpointPort{{Port: &p80, Protocol: &tcp}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"fd00::1"}, Conditions: discoveryv1.EndpointConditions{Ready: nil}}},
		}
		inv := NewWithClient(fake.NewClientset(svc, v4, v6), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "api", UID: "svc-api"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["total_endpoints"] != float64(2) || payload["ready_endpoints"] != float64(2) || payload["raw_ready_true"] != float64(1) || payload["raw_ready_unset"] != float64(1) {
			t.Fatalf("distinct address families/raw counts wrong: %+v", payload)
		}
		md := bundle.RenderMarkdown(b, false)
		if !strings.Contains(strings.ToLower(md), "end-to-end") || !strings.Contains(md, "unset raw ready condition") {
			t.Fatalf("markdown must surface unset readiness and connectivity disclaimer:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})
}

func TestR09NamespaceFindingsAndServiceTruncation(t *testing.T) {
	makeServices := func(n int) []runtime.Object {
		objs := make([]runtime.Object, 0, n)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("svc-%02d", i+1)
			objs = append(objs, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("uid-" + name)},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, ClusterIP: fmt.Sprintf("10.96.0.%d", i+10)},
			})
		}
		return objs
	}

	t.Run("restarting pod, stalled deployment, and 21 services surface in heading and body with truncation", func(t *testing.T) {
		objs := makeServices(21)
		objs = append(objs,
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "api-crash", Namespace: "apps", UID: "pod-c1"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "api:1"}}},
				Status: corev1.PodStatus{
					Phase:             corev1.PodRunning,
					Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
					ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true, RestartCount: 4}},
				},
			},
			&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "apps", UID: "dep-s1", Generation: 3},
				Spec:       appsv1.DeploymentSpec{Replicas: ptr(int32(2))},
				Status:     appsv1.DeploymentStatus{ObservedGeneration: 3, Replicas: 3, UpdatedReplicas: 1, ReadyReplicas: 2, AvailableReplicas: 2, UnavailableReplicas: 1},
			},
		)
		inv := NewWithClient(fake.NewClientset(objs...), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		md := bundle.RenderMarkdown(b, false)
		if !strings.Contains(md, "**Top findings:**") || !strings.Contains(md, "1 unhealthy Pod(s)") || !strings.Contains(md, "1 degraded Deployment(s)") {
			t.Fatalf("namespace top findings missing workload counts:\n%s", md)
		}
		if !strings.Contains(b.SummaryMarkdown, "Namespace Pods sample found **1**") || !strings.Contains(b.SummaryMarkdown, "Namespace Deployments sample found **1**") {
			t.Fatalf("namespace cited body missing workload counts:\n%s", b.SummaryMarkdown)
		}
		svcObs := findObservation(t, b.Investigation, "Namespace Services")
		var payload map[string]any
		_ = json.Unmarshal([]byte(svcObs.Payload), &payload)
		if payload["fetched_count"] != float64(21) || payload["retained_count"] != float64(20) || payload["omitted_count"] != float64(1) || payload["truncated"] != true {
			t.Fatalf("21 services must track fetched=21, retained=20, omitted=1, truncated=true: %+v", payload)
		}
		if inv.Outcome == nil || !inv.Outcome.Usable || inv.Outcome.Status != core.StatusPartial || !strings.Contains(strings.Join(inv.Outcome.Gaps, " "), "Namespace Services") {
			t.Fatalf("missing typed gap for the omitted service: %+v", inv.Outcome)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("20 services without continuation is not truncated; 49 without continuation and continued page are truncated", func(t *testing.T) {
		// Exactly 20 without continuation -> truncated=false, omitted=0
		inv20 := NewWithClient(fake.NewClientset(makeServices(20)...), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
		svc20 := findObservation(t, inv20, "Namespace Services")
		if inv20.Outcome == nil || inv20.Outcome.Status != core.StatusCompleted || len(inv20.Outcome.Gaps) > 0 {
			t.Fatalf("all 20 Services retained: %+v", inv20.Outcome)
		}
		var p20 map[string]any
		_ = json.Unmarshal([]byte(svc20.Payload), &p20)
		if p20["fetched_count"] != float64(20) || p20["retained_count"] != float64(20) || p20["omitted_count"] != float64(0) || p20["truncated"] != false {
			t.Fatalf("20 services without continuation should not be truncated: %+v", p20)
		}

		// 49 without continuation -> truncated=true, omitted=29
		inv49 := NewWithClient(fake.NewClientset(makeServices(49)...), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
		svc49 := findObservation(t, inv49, "Namespace Services")
		var p49 map[string]any
		_ = json.Unmarshal([]byte(svc49.Payload), &p49)
		if p49["fetched_count"] != float64(49) || p49["retained_count"] != float64(20) || p49["omitted_count"] != float64(29) || p49["truncated"] != true {
			t.Fatalf("49 services without continuation must report truncation: %+v", p49)
		}

		// Continued page with 5 services -> truncated=true
		api := fake.NewClientset()
		api.PrependReactor("list", "services", func(action ktesting.Action) (bool, runtime.Object, error) {
			items := make([]corev1.Service, 5)
			for i := range items {
				items[i] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("svc-%d", i), Namespace: "apps", UID: types.UID(fmt.Sprintf("u-%d", i))}}
			}
			return true, &corev1.ServiceList{ListMeta: metav1.ListMeta{Continue: "more-svcs"}, Items: items}, nil
		})
		invCont := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
		svcCont := findObservation(t, invCont, "Namespace Services")
		var pCont map[string]any
		_ = json.Unmarshal([]byte(svcCont.Payload), &pCont)
		if pCont["fetched_count"] != float64(5) || pCont["retained_count"] != float64(5) || pCont["omitted_count"] != float64(0) || pCont["truncated"] != true {
			t.Fatalf("continued services page must report truncated=true: %+v", pCont)
		}
	})
}
