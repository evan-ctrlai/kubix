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

// Stats records integer counts of scrubbed items without storing redacted data.
type Stats struct {
	SecretsRedacted       int `json:"secrets_redacted"`
	SensitiveKeysRedacted int `json:"sensitive_keys_redacted"`
	ControlsStripped      int `json:"controls_stripped"`
	Truncations           int `json:"truncations"`
}

func (s *Stats) Add(other Stats) {
	s.SecretsRedacted += other.SecretsRedacted
	s.SensitiveKeysRedacted += other.SensitiveKeysRedacted
	s.ControlsStripped += other.ControlsStripped
	s.Truncations += other.Truncations
}

func (s Stats) Total() int {
	return s.SecretsRedacted + s.SensitiveKeysRedacted + s.ControlsStripped + s.Truncations
}

var (
	sensitiveKey   = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|private[-_]?key|set[-_]?cookie|cookie)`)
	privateKey     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	auth           = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	keyValue       = regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|client[-_]?secret|set[-_]?cookie|cookie)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|\[REDACTED\]|[^\s,;&}\]]+)`)
	urlCredentials = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@]+:[^\s/@]+@`)
	jwt            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	awsAccessKey   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	githubToken    = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	slackToken     = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	stripeKey      = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	googleAPIKey   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	cookieHeader   = regexp.MustCompile(`(?i)(\b(?:set-)?cookie\s*:\s*)([^\r\n]+)`)
	signedURLParam = regexp.MustCompile(`(?i)((?:^|[?&;])(?:x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential|sig|signature|access_token|id_token)=)([^&\s;"']+)`)
	ansi           = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07]*(?:\x07|\x1b\\\\))")
)

func Text(value string, maxChars int) string {
	out, _ := TextWithStats(value, maxChars)
	return out
}

func TextWithStats(value string, maxChars int) (string, Stats) {
	var stats Stats
	value, s := SanitizeWithStats(value, -1)
	stats.Add(s)
	if strings.Contains(value, "PRIVATE KEY-----") {
		value = replaceSecret(privateKey, value, Redacted, &stats)
	}
	if containsFoldASCII(value, "bearer") || containsFoldASCII(value, "basic") {
		value = replaceSecret(auth, value, "${1} "+Redacted, &stats)
	}
	if strings.IndexByte(value, ':') >= 0 && containsFoldASCII(value, "cookie") {
		value = replaceSecret(cookieHeader, value, "${1}"+Redacted, &stats)
	}
	if (strings.IndexByte(value, ':') >= 0 || strings.IndexByte(value, '=') >= 0) && hasSensitiveKeyword(value) {
		value = replaceSecret(keyValue, value, "${1}"+Redacted, &stats)
	}
	if strings.IndexByte(value, '@') >= 0 && strings.Contains(value, "://") {
		value = replaceSecret(urlCredentials, value, "${1}"+Redacted+"@", &stats)
	}
	if strings.IndexByte(value, '=') >= 0 && (strings.IndexByte(value, '?') >= 0 || strings.IndexByte(value, '&') >= 0 || strings.IndexByte(value, ';') >= 0 || containsFoldASCII(value, "sig=") || containsFoldASCII(value, "signature=") || containsFoldASCII(value, "_token=")) {
		value = replaceSecret(signedURLParam, value, "${1}"+Redacted, &stats)
	}
	if strings.Contains(value, "eyJ") {
		value = replaceSecret(jwt, value, Redacted, &stats)
	}
	if strings.Contains(value, "AKIA") || strings.Contains(value, "ASIA") {
		value = replaceSecret(awsAccessKey, value, Redacted, &stats)
	}
	if strings.Contains(value, "ghp_") || strings.Contains(value, "gho_") || strings.Contains(value, "ghu_") || strings.Contains(value, "ghs_") || strings.Contains(value, "ghr_") || strings.Contains(value, "github_pat_") {
		value = replaceSecret(githubToken, value, Redacted, &stats)
	}
	if strings.Contains(value, "xox") {
		value = replaceSecret(slackToken, value, Redacted, &stats)
	}
	if strings.Contains(value, "_live_") || strings.Contains(value, "_test_") {
		value = replaceSecret(stripeKey, value, Redacted, &stats)
	}
	if strings.Contains(value, "AIza") {
		value = replaceSecret(googleAPIKey, value, Redacted, &stats)
	}
	out, truncated := boundWithFlag(value, maxChars)
	if truncated {
		stats.Truncations++
	}
	return out, stats
}

func replaceSecret(re *regexp.Regexp, value, repl string, stats *Stats) string {
	if matches := re.FindAllStringIndex(value, -1); len(matches) > 0 {
		stats.SecretsRedacted += len(matches)
		return re.ReplaceAllString(value, repl)
	}
	return value
}

// Sanitize removes terminal controls and bounds already-redacted display text.
// It preserves quoting in serialized formats; raw evidence must use Text or Value.
func Sanitize(value string, maxChars int) string {
	out, _ := SanitizeWithStats(value, maxChars)
	return out
}

func SanitizeWithStats(value string, maxChars int) (string, Stats) {
	var stats Stats
	if strings.IndexByte(value, '\x1b') >= 0 {
		if matches := ansi.FindAllStringIndex(value, -1); len(matches) > 0 {
			stats.ControlsStripped += len(matches)
			value = ansi.ReplaceAllString(value, "")
		}
	}
	if hasControlChar(value) {
		value = strings.Map(func(r rune) rune {
			if (r < 32 && r != '\n' && r != '\t') || (r >= 127 && r <= 159) {
				stats.ControlsStripped++
				return -1
			}
			return r
		}, value)
	}
	out, truncated := boundWithFlag(value, maxChars)
	if truncated {
		stats.Truncations++
	}
	return out, stats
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
		containsFoldASCII(s, "key") ||
		containsFoldASCII(s, "cookie")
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

func boundWithFlag(value string, maxChars int) (string, bool) {
	if maxChars < 0 || len(value) <= maxChars {
		return value, false
	}
	count := 0
	for i := range value {
		if count == maxChars {
			return value[:i] + "\n[TRUNCATED]", true
		}
		count++
	}
	return value, false
}

func Value(value any, maxChars int) any {
	out, _ := ValueWithStats(value, maxChars)
	return out
}

func ValueWithStats(value any, maxChars int) (any, Stats) {
	var directStats Stats
	if out, ok := walkDirect(value, maxChars, 0, &directStats); ok {
		return out, directStats
	}
	// Normalize typed Kubernetes structs/slices without retaining mutable aliases.
	data, err := json.Marshal(value)
	if err != nil {
		return TextWithStats(fmt.Sprint(value), maxChars)
	}
	var normalized any
	if json.Unmarshal(data, &normalized) != nil {
		return nil, Stats{}
	}
	var stats Stats
	return walk(normalized, maxChars, 0, &stats), stats
}

func walkDirect(value any, maxChars, depth int, stats *Stats) (any, bool) {
	if depth >= 12 {
		stats.Truncations++
		return "[MAX_DEPTH]", true
	}
	switch v := value.(type) {
	case nil, bool:
		return v, true
	case string:
		out, s := TextWithStats(v, maxChars)
		stats.Add(s)
		return out, true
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
				rk, ks := TextWithStats(k, 200)
				stats.Add(ks)
				if isSensitiveKey(k) {
					stats.SensitiveKeysRedacted++
					result[rk] = Redacted
					continue
				}
				child, ok := walkDirect(item, maxChars, depth+1, stats)
				if !ok {
					return nil, false
				}
				result[rk] = child
			}
			return result, true
		}
		stats.Truncations++
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keys = keys[:100]
		result := make(map[string]any, len(keys))
		for _, k := range keys {
			rk, ks := TextWithStats(k, 200)
			stats.Add(ks)
			if isSensitiveKey(k) {
				stats.SensitiveKeysRedacted++
				result[rk] = Redacted
				continue
			}
			child, ok := walkDirect(v[k], maxChars, depth+1, stats)
			if !ok {
				return nil, false
			}
			result[rk] = child
		}
		return result, true
	case []any:
		if v == nil {
			return nil, true
		}
		n := len(v)
		if n > 100 {
			n = 100
			stats.Truncations++
		}
		result := make([]any, n)
		for i := 0; i < n; i++ {
			child, ok := walkDirect(v[i], maxChars, depth+1, stats)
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

func walk(value any, maxChars, depth int, stats *Stats) any {
	if depth >= 12 {
		stats.Truncations++
		return "[MAX_DEPTH]"
	}
	switch v := value.(type) {
	case map[string]any:
		if len(v) <= 100 {
			result := make(map[string]any, len(v))
			for k, item := range v {
				rk, ks := TextWithStats(k, 200)
				stats.Add(ks)
				if isSensitiveKey(k) {
					stats.SensitiveKeysRedacted++
					result[rk] = Redacted
				} else {
					result[rk] = walk(item, maxChars, depth+1, stats)
				}
			}
			return result
		}
		stats.Truncations++
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keys = keys[:100]
		result := make(map[string]any, len(keys))
		for _, k := range keys {
			rk, ks := TextWithStats(k, 200)
			stats.Add(ks)
			if isSensitiveKey(k) {
				stats.SensitiveKeysRedacted++
				result[rk] = Redacted
			} else {
				result[rk] = walk(v[k], maxChars, depth+1, stats)
			}
		}
		return result
	case []any:
		if len(v) > 100 {
			v = v[:100]
			stats.Truncations++
		}
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = walk(item, maxChars, depth+1, stats)
		}
		return result
	case string:
		out, s := TextWithStats(v, maxChars)
		stats.Add(s)
		return out
	default:
		return v
	}
}
