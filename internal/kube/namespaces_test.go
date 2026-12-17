package kube

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestListNamespacesBoundedSortedAndReadOnly(t *testing.T) {
	api := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "payments"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "checkout"}},
	)
	b := NewWithClient(api, "test", "default")
	names, limited, err := b.ListNamespaces(context.Background(), 2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !limited || len(names) != 2 {
		t.Fatalf("expected bounded sample of 2, got len=%d limited=%v names=%v", len(names), limited, names)
	}
	if names[0] > names[1] {
		t.Fatalf("namespaces not sorted: %v", names)
	}
	for _, action := range api.Actions() {
		if action.GetVerb() != "list" || action.GetResource().Resource != "namespaces" {
			t.Fatalf("unexpected action: %v", action)
		}
	}
}

func TestListNamespacesHandlesForbiddenInvalidLimitAndCancel(t *testing.T) {
	api := fake.NewClientset()
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "", nil)
	})
	b := NewWithClient(api, "test", "default")
	if _, _, err := b.ListNamespaces(context.Background(), 0); err == nil {
		t.Fatal("accepted zero limit")
	}
	if _, _, err := b.ListNamespaces(context.Background(), 101); err == nil {
		t.Fatal("accepted oversized limit")
	}
	if len(api.Actions()) != 0 {
		t.Fatalf("invalid limits called API: %v", api.Actions())
	}
	_, _, err := b.ListNamespaces(context.Background(), 50)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected safe 403 error, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := b.ListNamespaces(ctx, 50); err == nil {
		t.Fatal("cancelled context succeeded")
	}
}

func TestListNamespacesContinuationMarksLimited(t *testing.T) {
	api := fake.NewClientset()
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.NamespaceList{
			ListMeta: metav1.ListMeta{Continue: "next-page"},
			Items:    []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}},
		}, nil
	})
	b := NewWithClient(api, "test", "default")
	names, limited, err := b.ListNamespaces(context.Background(), 50)
	if err != nil || !limited || len(names) != 1 || names[0] != "apps" {
		t.Fatalf("unexpected result: names=%v limited=%v err=%v", names, limited, err)
	}
}
