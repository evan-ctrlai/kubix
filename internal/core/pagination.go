package core

import "context"

const MaxResourceCursorBytes = 8192

// ResourcePage is one bounded read. NextCursor is opaque and must be reused
// only with the same kind, namespace, query and page size. It is not evidence
// or a model tool argument. An empty NextCursor means no further page is known.
type ResourcePage struct {
	Result     ToolResult
	NextCursor string
}

// ResourcePageReader is an optional capability for explicit UI pagination.
// Each invocation performs at most one API list operation, never an auto-scan.
type ResourcePageReader interface {
	ListResourcesPage(ctx context.Context, kind, namespace, query string, limit int, cursor string) ResourcePage
}

// FitEncodedPrefix returns the longest whole-item prefix whose encoded bytes fit.
// Callers supply the final encoding and budget. Size must grow with prefix length.
func FitEncodedPrefix(total int, marshalFn func(n int) ([]byte, error), maxBytes int) (int, []byte, bool) {
	lo, hi := 0, total
	bestN := -1
	var bestEnc []byte
	for lo <= hi {
		mid := lo + (hi-lo)/2
		enc, err := marshalFn(mid)
		if err == nil && len(enc) <= maxBytes {
			bestN = mid
			bestEnc = enc
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestN < 0 {
		return 0, nil, false
	}
	return bestN, bestEnc, true
}
