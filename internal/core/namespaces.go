package core

import "context"

// NamespaceLister is an optional read-only capability for bounded in-app
// namespace discovery. Permission denials are non-fatal: operators can always
// enter a known namespace explicitly without cluster-wide list access.
type NamespaceLister interface {
	ListNamespaces(ctx context.Context, limit int) (names []string, limited bool, err error)
}
