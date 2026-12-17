package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/config"
)

func TestSessionOpenerIsolatedScopeAndCancellation(t *testing.T) {
	fixture := `apiVersion: v1
kind: Config
current-context: first
clusters:
- name: fake
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: first
  context:
    cluster: fake
    namespace: first-ns
- name: second
  context:
    cluster: fake
    namespace: second-ns
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	opener := sessionOpener(Options{Kubeconfig: path}, config.DefaultModelSettings())
	first, err := opener(context.Background(), "first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := opener(context.Background(), "second")
	if err != nil {
		t.Fatal(err)
	}
	if first.Backend.Namespace() != "first-ns" || second.Backend.Namespace() != "second-ns" {
		t.Fatal("lost selected namespace")
	}
	if first.Backend == second.Backend || first.Investigator == second.Investigator {
		t.Fatal("sessions share mutable investigator or backend")
	}
	for _, i := range []interface{}{first.Investigator, second.Investigator} {
		if c, ok := i.(interface{ Close() }); ok {
			c.Close()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bad, err := opener(ctx, "second")
	if !errors.Is(err, context.Canceled) || bad.Backend != nil || bad.Investigator != nil {
		t.Fatalf("cancelled opener=%+v %v", bad, err)
	}
	if _, err := opener(context.Background(), "missing"); err == nil {
		t.Fatal("unknown context succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(after) != fixture {
		t.Fatal("factory wrote config")
	}
}

func TestNamespaceSessionOpenerIsolatedScopeAndCancellation(t *testing.T) {
	fixture := `apiVersion: v1
kind: Config
current-context: first
clusters:
- name: fake
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: first
  context:
    cluster: fake
    namespace: first-ns
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	opener := namespaceSessionOpener(Options{Kubeconfig: path}, config.DefaultModelSettings())
	scoped, err := opener(context.Background(), "first", "payments", false)
	if err != nil {
		t.Fatalf("explicit namespace failed: %v", err)
	}
	if scoped.Backend.Namespace() != "payments" || scoped.Backend.ContextName() != "first" {
		t.Fatalf("unexpected scoped backend: ctx=%q ns=%q", scoped.Backend.ContextName(), scoped.Backend.Namespace())
	}
	all, err := opener(context.Background(), "first", "", true)
	if err != nil {
		t.Fatalf("all-namespaces failed: %v", err)
	}
	if all.Backend.Namespace() != "" || all.Backend.ContextName() != "first" {
		t.Fatalf("unexpected all-namespaces backend: ctx=%q ns=%q", all.Backend.ContextName(), all.Backend.Namespace())
	}
	if scoped.Backend == all.Backend || scoped.Investigator == all.Investigator {
		t.Fatal("namespace sessions share mutable state")
	}
	for _, i := range []any{scoped.Investigator, all.Investigator} {
		if c, ok := i.(interface{ Close() }); ok {
			c.Close()
		}
	}
	if _, err := opener(context.Background(), "first", "INVALID_NS", false); err == nil {
		t.Fatal("invalid namespace succeeded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if bad, err := opener(ctx, "first", "payments", false); !errors.Is(err, context.Canceled) || bad.Backend != nil || bad.Investigator != nil {
		t.Fatalf("cancelled namespace opener=%+v %v", bad, err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != fixture {
		t.Fatal("namespace opener modified kubeconfig")
	}
}
