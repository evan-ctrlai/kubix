package kube

import (
	"context"
	"errors"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/evan-ctrlai/kubix/internal/core"
)

var _ core.NamespaceLister = (*Backend)(nil)

// ListNamespaces performs a single bounded read-only page of cluster namespaces.
// It never auto-paginates. Permission denials (403) are returned as safe errors
// so the terminal can keep explicit namespace entry available.
func (b *Backend) ListNamespaces(ctx context.Context, limit int) ([]string, bool, error) {
	if limit < 1 || limit > maxList {
		return nil, false, errors.New("limit must be between 1 and 100")
	}
	if ctx.Err() != nil {
		return nil, false, errors.New(failure("list_namespaces", ctx.Err()).Errors[0])
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	list, err := b.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{Limit: int64(limit)})
	if err != nil {
		return nil, false, errors.New(failure("list_namespaces", err).Errors[0])
	}
	seen := make(map[string]bool, min(len(list.Items), limit))
	names := make([]string, 0, min(len(list.Items), limit))
	for i := 0; i < min(len(list.Items), limit); i++ {
		name := list.Items[i].Name
		if name == "" || seen[name] || len(validation.IsDNS1123Label(name)) != 0 {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	limited := list.Continue != "" || len(list.Items) > limit
	return names, limited, nil
}
