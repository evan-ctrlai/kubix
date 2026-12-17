// Package redact performs best-effort credential redaction and removes terminal controls.
// It complements whitelisted collection; it cannot recognize every application secret.
package redact

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

const Redacted = "[REDACTED]"

var (
	sensitiveKey   = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|private[-_]?key)`)
	privateKey     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	auth           = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	keyValue       = regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|client[-_]?secret)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}\]]+)`)
	urlCredentials = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@]+:[^\s/@]+@`)
	jwt            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	ansi           = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07]*(?:\x07|\x1b\\\\))")
)

func Text(value string, maxChars int) string {
	value = Sanitize(value, -1)
	if strings.Contains(value, "PRIVATE KEY-----") {
		value = privateKey.ReplaceAllString(value, Redacted)
	}
	if containsFoldASCII(value, "bearer") || containsFoldASCII(value, "basic") {
		value = auth.ReplaceAllString(value, "${1} "+Redacted)
	}
	if (strings.IndexByte(value, ':') >= 0 || strings.IndexByte(value, '=') >= 0) && hasSensitiveKeyword(value) {
		value = keyValue.ReplaceAllString(value, "${1}"+Redacted)
	}
	if strings.IndexByte(value, '@') >= 0 && strings.Contains(value, "://") {
		value = urlCredentials.ReplaceAllString(value, "${1}"+Redacted+"@")
	}
	if strings.Contains(value, "eyJ") {
		value = jwt.ReplaceAllString(value, Redacted)
	}
	return bound(value, maxChars)
}

// Sanitize removes terminal controls and bounds already-redacted display text.
// It preserves quoting in serialized formats; raw evidence must use Text or Value.
func Sanitize(value string, maxChars int) string {
	if strings.IndexByte(value, '\x1b') >= 0 {
		value = ansi.ReplaceAllString(value, "")
	}
	if hasControlChar(value) {
		value = strings.Map(func(r rune) rune {
			if (r < 32 && r != '\n' && r != '\t') || (r >= 127 && r <= 159) {
				return -1
			}
			return r
		}, value)
	}
	return bound(value, maxChars)
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x80 {
			if (b < 32 && b != '\n' && b != '\t') || b == 127 {
				return true
			}
			continue
		}
		for _, r := range s[i:] {
			if (r < 32 && r != '\n' && r != '\t') || (r >= 127 && r <= 159) {
				return true
			}
		}
		return false
	}
	return false
}

func hasSensitiveKeyword(s string) bool {
	return containsFoldASCII(s, "pass") ||
		containsFoldASCII(s, "pwd") ||
		containsFoldASCII(s, "secret") ||
		containsFoldASCII(s, "token") ||
		containsFoldASCII(s, "auth") ||
		containsFoldASCII(s, "cred") ||
		containsFoldASCII(s, "key")
}

// containsFoldASCII reports whether s contains lower (lowercase ASCII) using
// ASCII case-insensitive matching without allocating.
func containsFoldASCII(s, lower string) bool {
	n := len(lower)
	if n == 0 {
		return true
	}
	if n > len(s) {
		return false
	}
	first := lower[0]
	firstUpper := first - ('a' - 'A')
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != first && c != firstUpper {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func bound(value string, maxChars int) string {
	if maxChars < 0 || len(value) <= maxChars {
		return value
	}
	count := 0
	for i := range value {
		if count == maxChars {
			return value[:i] + "\n[TRUNCATED]"
		}
		count++
	}
	return value
}

func Value(value any, maxChars int) any {
	if out, ok := walkDirect(value, maxChars, 0); ok {
		return out
	}
	// Normalize typed Kubernetes structs/slices without retaining mutable aliases.
	data, err := json.Marshal(value)
	if err != nil {
		return Text(fmt.Sprint(value), maxChars)
	}
	var normalized any
	if json.Unmarshal(data, &normalized) != nil {
		return nil
	}
	return walk(normalized, maxChars, 0)
}

func walkDirect(value any, maxChars, depth int) (any, bool) {
	if depth >= 12 {
		return "[MAX_DEPTH]", true
	}
	switch v := value.(type) {
	case nil, bool:
		return v, true
	case string:
		return Text(v, maxChars), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, false
		}
		return v, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return f, true
	case int:
		return float64(v), true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint64:
		return float64(v), true
	case map[string]any:
		if v == nil {
			return nil, true
		}
		if len(v) <= 100 {
			result := make(map[string]any, len(v))
			for k, item := range v {
				if isSensitiveKey(k) {
					result[Text(k, 200)] = Redacted
					continue
				}
				child, ok := walkDirect(item, maxChars, depth+1)
				if !ok {
					return nil, false
				}
				result[Text(k, 200)] = child
			}
			return result, true
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keys = keys[:100]
		result := make(map[string]any, len(keys))
		for _, k := range keys {
			if isSensitiveKey(k) {
				result[Text(k, 200)] = Redacted
				continue
			}
			child, ok := walkDirect(v[k], maxChars, depth+1)
			if !ok {
				return nil, false
			}
			result[Text(k, 200)] = child
		}
		return result, true
	case []any:
		if v == nil {
			return nil, true
		}
		n := len(v)
		if n > 100 {
			n = 100
		}
		result := make([]any, n)
		for i := 0; i < n; i++ {
			child, ok := walkDirect(v[i], maxChars, depth+1)
			if !ok {
				return nil, false
			}
			result[i] = child
		}
		return result, true
	default:
		return nil, false
	}
}

func isSensitiveKey(k string) bool {
	return hasSensitiveKeyword(k) && sensitiveKey.MatchString(k)
}

func walk(value any, maxChars, depth int) any {
	if depth >= 12 {
		return "[MAX_DEPTH]"
	}
	switch v := value.(type) {
	case map[string]any:
		if len(v) <= 100 {
			result := make(map[string]any, len(v))
			for k, item := range v {
				if isSensitiveKey(k) {
					result[Text(k, 200)] = Redacted
				} else {
					result[Text(k, 200)] = walk(item, maxChars, depth+1)
				}
			}
			return result
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keys = keys[:100]
		result := make(map[string]any, len(keys))
		for _, k := range keys {
			if isSensitiveKey(k) {
				result[Text(k, 200)] = Redacted
			} else {
				result[Text(k, 200)] = walk(v[k], maxChars, depth+1)
			}
		}
		return result
	case []any:
		if len(v) > 100 {
			v = v[:100]
		}
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = walk(item, maxChars, depth+1)
		}
		return result
	case string:
		return Text(v, maxChars)
	default:
		return v
	}
}
