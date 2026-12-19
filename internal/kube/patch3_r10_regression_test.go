package kube

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestR10RedactionCountersAtProjectionAndHeaderSeparation(t *testing.T) {
	t.Run("synthetic label token=demo is counted once at projection and rendering is side-effect free", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "tok-pod", Namespace: "apps", UID: "uid-tok-1", ResourceVersion: "1",
				Labels: map[string]string{"app": "web", "token": "demo"},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
			},
		}
		inv := NewWithClient(fake.NewClientset(pod), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "tok-pod", UID: "uid-tok-1"}, "", nil)
		if inv.Redactions.SensitiveKeysRedacted != 1 || inv.Redactions.SecretsRedacted != 0 || inv.Redactions.ControlsStripped != 0 || inv.Redactions.Truncations != 0 {
			t.Fatalf("expected exact SensitiveKeysRedacted=1 (counted once), got %+v", inv.Redactions)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		before := b.RedactionSummary
		md1 := bundle.RenderMarkdown(b, false)
		_ = bundle.RenderMarkdown(b, true)
		_, _ = bundle.RenderJSON(b)
		md2 := bundle.RenderMarkdown(b, false)
		if b.RedactionSummary != before || inv.Redactions != before {
			t.Fatalf("rendering mutated redaction counters: before=%+v after=%+v inv=%+v", before, b.RedactionSummary, inv.Redactions)
		}
		if md1 != md2 {
			t.Fatalf("repeated markdown rendering diverged")
		}
		if !strings.Contains(md1, "`1 redacted`") {
			t.Fatalf("header missing 1 redacted:\n%s", md1)
		}
	})

	t.Run("controls-only fixture counts controls without increasing displayed redaction count", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "ctrl-pod", Namespace: "apps", UID: "uid-ctrl-1", ResourceVersion: "1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Message:           "\x1b[31mstarting\x1b[0m",
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
			},
		}
		inv := NewWithClient(fake.NewClientset(pod), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "ctrl-pod", UID: "uid-ctrl-1"}, "", nil)
		if inv.Redactions.ControlsStripped != 2 || inv.Redactions.SecretsRedacted != 0 || inv.Redactions.SensitiveKeysRedacted != 0 || inv.Redactions.Truncations != 0 {
			t.Fatalf("expected exact ControlsStripped=2, got %+v", inv.Redactions)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		md := bundle.RenderMarkdown(b, false)
		if !strings.Contains(md, "`0 redacted`") {
			t.Fatalf("controls-only fixture increased displayed redaction count:\n%s", md)
		}
	})

	t.Run("truncation-only fixture counts truncation without increasing displayed redaction count", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "trunc-pod", Namespace: "apps", UID: "uid-trunc-1", ResourceVersion: "1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Message:           strings.Repeat("a", 2500),
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
			},
		}
		inv := NewWithClient(fake.NewClientset(pod), "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "trunc-pod", UID: "uid-trunc-1"}, "", nil)
		if inv.Redactions.Truncations != 1 || inv.Redactions.SecretsRedacted != 0 || inv.Redactions.SensitiveKeysRedacted != 0 || inv.Redactions.ControlsStripped != 0 {
			t.Fatalf("expected exact Truncations=1, got %+v", inv.Redactions)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		md := bundle.RenderMarkdown(b, false)
		if !strings.Contains(md, "`0 redacted`") {
			t.Fatalf("truncation-only fixture increased displayed redaction count:\n%s", md)
		}
	})
}
