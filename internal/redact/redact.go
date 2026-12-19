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
	"unicode/utf8"
)

const (
	Redacted             = "[REDACTED]"
	truncationMarker     = "[TRUNCATED]"
	truncationLineMarker = "\n[TRUNCATED]"
)

// Stats records integer counts of scrubbed items and text sanitizations
// without storing redacted data.
//
// Redaction counts (SecretsRedacted, SensitiveKeysRedacted) measure credential
// values and sensitive map keys replaced with [REDACTED]. Sanitization counts
// (ControlsStripped, Truncations) measure removed ANSI/control sequences and
// size-limit truncations separately so truncations never inflate redaction totals.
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

// RedactedTotal returns only credential and sensitive-key redactions.
func (s Stats) RedactedTotal() int {
	return s.SecretsRedacted + s.SensitiveKeysRedacted
}

// SanitizedTotal returns non-secret sanitization transformations
// (stripped terminal controls and length/size truncations).
func (s Stats) SanitizedTotal() int {
	return s.ControlsStripped + s.Truncations
}

// Total returns all recorded transformations across redaction and sanitization.
func (s Stats) Total() int {
	return s.RedactedTotal() + s.SanitizedTotal()
}

var (
	sensitiveKey   = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|private[-_]?key|set[-_]?cookie|cookie)`)
	privateKey     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	auth           = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	keyValue       = regexp.MustCompile(`(?i)((?:\\?["'])?(?:password|passwd|pwd|secret|token|authorization|credential|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|set[-_]?cookie|cookie)(?:\\?["'])?\s*[:=]\s*)(?:\\"(?:\\\\\\\\|\\\\\\"|\\\\[^"\\]|\\[^"\\]|[^"\\])*\\"|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\[REDACTED\]|[^\s,;&}\]]+)`)
	urlCredentials = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@]+:[^\s/@]+@`)
	jwt            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	awsAccessKey   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	githubToken    = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	slackToken     = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	stripeKey      = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	googleAPIKey   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	cookieHeader   = regexp.MustCompile(`(?i)(\b(?:set-)?cookie\s*:\s*)([^\r\n]+)`)
	signedURLParam = regexp.MustCompile(`(?i)((?:^|[?&;])(?:x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential|sig|signature|access_token|id_token)=)([^&\s;"']+)`)
	ansi           = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]|\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|[ -/]+[0-~]|[78=>cDEMNOZ\\\\])")
)

func Text(value string, maxChars int) string {
	out, _ := TextWithStats(value, maxChars)
	return out
}

const (
	flagEsc uint16 = 1 << iota
	flagCtrl
	flagColon
	flagEq
	flagAt
	flagDash
	flagUnderscore
	flagB
	flagUpperA
	flagUpperJ
	flagLowerX
	flagQuerySep
	flagUnicodeFold
)

var textFlagTable = buildTextFlagTable()

func buildTextFlagTable() [256]uint16 {
	var t [256]uint16
	for b := 0; b < 32; b++ {
		if b != '\n' && b != '\t' {
			t[b] = flagCtrl
		}
	}
	t['\x1b'] = flagEsc | flagCtrl
	t[127] = flagCtrl
	t[':'] = flagColon
	t['='] = flagEq
	t['@'] = flagAt
	t['-'] = flagDash
	t['_'] = flagUnderscore
	t['b'] = flagB
	t['B'] = flagB
	t['A'] = flagUpperA
	t['J'] = flagUpperJ
	t['x'] = flagLowerX
	t['?'] = flagQuerySep
	t['&'] = flagQuerySep
	t[';'] = flagQuerySep
	return t
}

func scanTextFlags(s string) uint16 {
	var flags uint16
	for i := 0; i < len(s); i++ {
		b := s[i]
		flags |= textFlagTable[b]
		if b >= 0x80 {
			if b == 0xc2 && i+1 < len(s) && s[i+1] >= 0x80 && s[i+1] <= 0x9f {
				flags |= flagCtrl
			} else if (b == 0xc5 && i+1 < len(s) && s[i+1] == 0xbf) ||
				(b == 0xe2 && i+2 < len(s) && s[i+1] == 0x84 && s[i+2] == 0xaa) {
				flags |= flagUnicodeFold
			}
		}
	}
	return flags
}

func TextWithStats(value string, maxChars int) (string, Stats) {
	redacted, stats := redactTextUnbounded(value)
	out, truncated := boundWithFlag(redacted, maxChars)
	if !truncated {
		return out, stats
	}
	stats.Truncations++
	out, extra := stabilizeTruncatedText(redacted, out, maxChars)
	stats.Add(extra)
	return out, stats
}

func redactTextUnbounded(value string) (string, Stats) {
	var stats Stats
	flags := scanTextFlags(value)
	if flags&(flagEsc|flagCtrl) != 0 {
		value, stats = sanitizeWithFlags(value, -1, flags)
		flags = scanTextFlags(value)
	}
	if flags&flagDash != 0 && strings.Contains(value, "PRIVATE KEY-----") {
		value = replaceSecretLiteral(privateKey, value, Redacted, &stats)
	}
	if flags&flagB != 0 && (flags&flagUnicodeFold != 0 || containsFoldASCII(value, "bearer") || containsFoldASCII(value, "basic")) {
		value = replaceSecretKeepGroup1(auth, value, " "+Redacted, &stats)
	}
	if flags&(flagColon|flagEq) != 0 {
		hasKW, hasCookie := true, true
		if flags&flagUnicodeFold == 0 {
			hasKW, hasCookie = scanSensitiveKeywords(value)
		}
		if flags&flagColon != 0 && hasCookie {
			value = replaceSecretKeepGroup1(cookieHeader, value, Redacted, &stats)
		}
		if hasKW {
			value = replaceSecretKeepGroup1(keyValue, value, Redacted, &stats)
		}
	}
	if flags&flagEq != 0 && (flags&(flagQuerySep|flagUnicodeFold) != 0 || hasSignedURLPrefix(value)) {
		value = replaceSecretKeepGroup1(signedURLParam, value, Redacted, &stats)
	}
	if flags&(flagAt|flagColon) == (flagAt|flagColon) && strings.Contains(value, "://") {
		value = replaceSecretKeepGroup1(urlCredentials, value, Redacted+"@", &stats)
	}
	if flags&flagUpperJ != 0 && strings.Contains(value, "eyJ") {
		value = replaceSecretLiteral(jwt, value, Redacted, &stats)
	}
	if flags&flagUpperA != 0 {
		if strings.Contains(value, "AKIA") || strings.Contains(value, "ASIA") {
			value = replaceSecretLiteral(awsAccessKey, value, Redacted, &stats)
		}
		if strings.Contains(value, "AIza") {
			value = replaceSecretLiteral(googleAPIKey, value, Redacted, &stats)
		}
	}
	if flags&flagUnderscore != 0 {
		if strings.Contains(value, "ghp_") || strings.Contains(value, "gho_") || strings.Contains(value, "ghu_") || strings.Contains(value, "ghs_") || strings.Contains(value, "ghr_") || strings.Contains(value, "github_pat_") {
			value = replaceSecretLiteral(githubToken, value, Redacted, &stats)
		}
		if strings.Contains(value, "_live_") || strings.Contains(value, "_test_") {
			value = replaceSecretLiteral(stripeKey, value, Redacted, &stats)
		}
	}
	if flags&(flagLowerX|flagDash) == (flagLowerX|flagDash) && strings.Contains(value, "xox") {
		value = replaceSecretLiteral(slackToken, value, Redacted, &stats)
	}
	return value, stats
}

func replaceSecretLiteral(re *regexp.Regexp, value, repl string, stats *Stats) string {
	matches := re.FindAllStringIndex(value, -1)
	if len(matches) == 0 {
		return value
	}
	stats.SecretsRedacted += len(matches)
	var b strings.Builder
	b.Grow(len(value) + len(matches)*len(repl))
	prev := 0
	for _, m := range matches {
		b.WriteString(value[prev:m[0]])
		b.WriteString(repl)
		prev = m[1]
	}
	b.WriteString(value[prev:])
	return b.String()
}

func replaceSecretKeepGroup1(re *regexp.Regexp, value, suffix string, stats *Stats) string {
	matches := re.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return value
	}
	changed := 0
	for _, m := range matches {
		if m[2] >= 0 && m[3] >= m[2] && value[m[3]:m[1]] == suffix {
			continue
		}
		changed++
	}
	if changed == 0 {
		return value
	}
	stats.SecretsRedacted += changed
	var b strings.Builder
	b.Grow(len(value) + changed*len(suffix))
	prev := 0
	for _, m := range matches {
		if m[2] >= 0 && m[3] >= m[2] && value[m[3]:m[1]] == suffix {
			continue
		}
		b.WriteString(value[prev:m[0]])
		if m[2] >= 0 && m[3] >= m[2] {
			b.WriteString(value[m[2]:m[3]])
		}
		b.WriteString(suffix)
		prev = m[1]
	}
	b.WriteString(value[prev:])
	return b.String()
}

// Sanitize removes terminal controls and bounds already-redacted display text.
// It preserves quoting in serialized formats; raw evidence must use Text or Value.
func Sanitize(value string, maxChars int) string {
	out, _ := SanitizeWithStats(value, maxChars)
	return out
}

func SanitizeWithStats(value string, maxChars int) (string, Stats) {
	var flags uint16
	if strings.IndexByte(value, '\x1b') >= 0 {
		flags |= flagEsc
	}
	if hasControlChar(value) {
		flags |= flagCtrl
	}
	return sanitizeWithFlags(value, maxChars, flags)
}

func sanitizeWithFlags(value string, maxChars int, flags uint16) (string, Stats) {
	var stats Stats
	if flags&flagEsc != 0 {
		matches := ansi.FindAllStringIndex(value, -1)
		if len(matches) > 0 {
			stats.ControlsStripped += len(matches)
			var b strings.Builder
			b.Grow(len(value))
			prev := 0
			for _, m := range matches {
				b.WriteString(value[prev:m[0]])
				prev = m[1]
			}
			b.WriteString(value[prev:])
			value = b.String()
		}
	}
	if flags&flagCtrl != 0 && (flags&flagEsc == 0 || hasControlChar(value)) {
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
		if b == 0xc2 && i+1 < len(s) && s[i+1] >= 0x80 && s[i+1] <= 0x9f {
			return true
		}
	}
	return false
}

func hasSensitiveKeyword(s string) bool {
	kw, _ := scanSensitiveKeywords(s)
	return kw
}

// scanSensitiveKeywords performs a single zero-allocation ASCII case-insensitive
// scan for any sensitive key/value keyword and specifically tracks "cookie".
func scanSensitiveKeywords(s string) (hasKeyword, hasCookie bool) {
	n := len(s)
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch c {
		case 'p':
			if !hasKeyword && (hasFoldAt(s, i+1, "ass") || hasFoldAt(s, i+1, "wd")) {
				hasKeyword = true
			}
		case 's':
			if !hasKeyword && hasFoldAt(s, i+1, "ecret") {
				hasKeyword = true
			}
		case 't':
			if !hasKeyword && hasFoldAt(s, i+1, "oken") {
				hasKeyword = true
			}
		case 'a':
			if !hasKeyword && hasFoldAt(s, i+1, "uth") {
				hasKeyword = true
			}
		case 'c':
			if !hasCookie && hasFoldAt(s, i+1, "ookie") {
				hasCookie = true
				hasKeyword = true
			} else if !hasKeyword && hasFoldAt(s, i+1, "red") {
				hasKeyword = true
			}
		case 'k':
			if !hasKeyword && hasFoldAt(s, i+1, "ey") {
				hasKeyword = true
			}
		}
		if hasKeyword && hasCookie {
			return true, true
		}
	}
	return hasKeyword, hasCookie
}

func hasSignedURLPrefix(s string) bool {
	return hasFoldAt(s, 0, "sig=") ||
		hasFoldAt(s, 0, "signature=") ||
		hasFoldAt(s, 0, "access_token=") ||
		hasFoldAt(s, 0, "id_token=") ||
		hasFoldAt(s, 0, "x-amz-") ||
		hasFoldAt(s, 0, "x-goog-")
}

func hasFoldAt(s string, offset int, lower string) bool {
	if offset+len(lower) > len(s) {
		return false
	}
	for j := 0; j < len(lower); j++ {
		b := s[offset+j]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lower[j] {
			return false
		}
	}
	return true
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
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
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
	if maxChars < len(truncationLineMarker) {
		count := 0
		for range value {
			if count == maxChars {
				if maxChars >= len(truncationMarker) {
					return truncationMarker, true
				}
				return "", true
			}
			count++
		}
		return value, false
	}
	budget := maxChars - len(truncationLineMarker)
	cutIdx := 0
	count := 0
	for i := range value {
		if count == budget {
			cutIdx = i
		}
		if count == maxChars {
			cutIdx = backoffRedacted(value, cutIdx)
			if cutIdx == 0 {
				return truncationMarker, true
			}
			return value[:cutIdx] + truncationLineMarker, true
		}
		count++
	}
	return value, false
}

// stabilizeTruncatedText guarantees that a truncated TextWithStats output is a
// fixed point of TextWithStats: it stays within maxChars runes, preserves an
// intact truncation marker, and neither leaks newly bounded secrets nor
// re-triggers redaction against the truncation marker on a second pass.
func stabilizeTruncatedText(redacted, candidate string, maxChars int) (string, Stats) {
	if candidate == "" || candidate == truncationMarker {
		return candidate, Stats{}
	}
	prefix, ok := strings.CutSuffix(candidate, truncationLineMarker)
	if !ok {
		return candidate, Stats{}
	}
	for len(prefix) > 0 {
		candidate = prefix + truncationLineMarker
		rechecked, reStats := redactTextUnbounded(candidate)
		if rechecked == candidate {
			return candidate, Stats{}
		}
		if strings.HasSuffix(rechecked, truncationLineMarker) && runeCountAtMost(rechecked, maxChars) {
			if again, _ := redactTextUnbounded(rechecked); again == rechecked {
				return rechecked, reStats
			}
		}
		diff := firstDiffIndex(candidate, rechecked)
		if diff < len(prefix) {
			for diff > 0 && !utf8.RuneStart(prefix[diff]) {
				diff--
			}
			prefix = prefix[:diff]
		} else if idx := strings.LastIndexAny(prefix, ":="); idx >= 0 {
			prefix = prefix[:idx]
		} else {
			prefix = dropLastRune(prefix)
		}
		prefix = redacted[:backoffRedacted(redacted, len(prefix))]
	}
	return truncationMarker, Stats{}
}

func backoffRedacted(full string, cutIdx int) int {
	if cutIdx <= 0 || cutIdx >= len(full) {
		return cutIdx
	}
	start := max(0, cutIdx-len(Redacted)+1)
	for i := start; i < cutIdx; i++ {
		if i+len(Redacted) <= len(full) && full[i:i+len(Redacted)] == Redacted {
			return i
		}
	}
	return cutIdx
}

func runeCountAtMost(s string, maxChars int) bool {
	if maxChars < 0 || len(s) <= maxChars {
		return true
	}
	count := 0
	for range s {
		count++
		if count > maxChars {
			return false
		}
	}
	return true
}

func firstDiffIndex(a, b string) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

func dropLastRune(s string) string {
	if len(s) == 0 {
		return s
	}
	_, size := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-max(size, 1)]
}

// TruncateUTF8Bytes bounds data to at most maxBytes of valid UTF-8, reserving
// space for suffix when truncation occurs and trimming at most one incomplete
// trailing UTF-8 sequence (<= 3 bytes) without rescanning the entire prefix.
// Malformed UTF-8 bytes are normalized to U+FFFD in a single linear pass so
// leading invalid bytes never wipe subsequent valid text.
func TruncateUTF8Bytes(data []byte, maxBytes int, suffix string) (string, bool) {
	if maxBytes <= 0 {
		return "", len(data) > 0
	}
	if len(data) <= maxBytes {
		if utf8.Valid(data) {
			return string(data), false
		}
		sanitized, truncated := fitUTF8Bytes(data, maxBytes)
		if !truncated {
			return sanitized, false
		}
	}
	budget := maxBytes - len(suffix)
	if budget <= 0 {
		out, _ := fitUTF8Bytes([]byte(suffix), maxBytes)
		return out, true
	}
	cut := trimIncompleteTrailingUTF8(data[:min(len(data), budget)])
	if utf8.Valid(cut) {
		return string(cut) + suffix, true
	}
	prefix, _ := fitUTF8Bytes(data, budget)
	return prefix + suffix, true
}

// TruncateUTF8String bounds s to at most maxBytes of valid UTF-8 using the
// same trailing-rune and malformed-UTF-8 guarantees as TruncateUTF8Bytes.
func TruncateUTF8String(s string, maxBytes int, suffix string) (string, bool) {
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s, false
	}
	return TruncateUTF8Bytes([]byte(s), maxBytes, suffix)
}

func trimIncompleteTrailingUTF8(b []byte) []byte {
	n := len(b)
	if n == 0 || b[n-1] < utf8.RuneSelf {
		return b
	}
	start := max(0, n-utf8.UTFMax+1)
	for i := n - 1; i >= start; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i]
			}
			return b
		}
	}
	return b
}

func fitUTF8Bytes(data []byte, maxBytes int) (string, bool) {
	var b strings.Builder
	b.Grow(min(len(data), maxBytes))
	for i := 0; i < len(data); {
		if data[i] < utf8.RuneSelf {
			if b.Len()+1 > maxBytes {
				return b.String(), true
			}
			b.WriteByte(data[i])
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		runeBytes := size
		if r == utf8.RuneError && size == 1 {
			runeBytes = utf8.RuneLen(utf8.RuneError)
		}
		if b.Len()+runeBytes > maxBytes {
			return b.String(), true
		}
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.Write(data[i : i+size])
		}
		i += size
	}
	return b.String(), false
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
				if isSensitiveKey(k) || isSensitiveKey(rk) {
					stats.SensitiveKeysRedacted++
					result[rk] = Redacted
					continue
				}
				child, ok := walkDirect(item, maxChars, depth+1, stats)
				if !ok {
					return nil, false
				}
				if existing, exists := result[rk]; !exists || existing != Redacted {
					result[rk] = child
				}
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
			if isSensitiveKey(k) || isSensitiveKey(rk) {
				stats.SensitiveKeysRedacted++
				result[rk] = Redacted
				continue
			}
			child, ok := walkDirect(v[k], maxChars, depth+1, stats)
			if !ok {
				return nil, false
			}
			if existing, exists := result[rk]; !exists || existing != Redacted {
				result[rk] = child
			}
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

func hasUnicodeFoldRune(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0xc5 && i+1 < len(s) && s[i+1] == 0xbf {
			return true
		}
		if b == 0xe2 && i+2 < len(s) && s[i+1] == 0x84 && s[i+2] == 0xaa {
			return true
		}
	}
	return false
}

// IsSensitiveKey reports whether a map or label key name indicates a sensitive
// credential field whose associated value should be redacted.
func IsSensitiveKey(k string) bool {
	return isSensitiveKey(k)
}

func isSensitiveKey(k string) bool {
	return (hasSensitiveKeyword(k) || hasUnicodeFoldRune(k)) && sensitiveKey.MatchString(k)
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
				if isSensitiveKey(k) || isSensitiveKey(rk) {
					stats.SensitiveKeysRedacted++
					result[rk] = Redacted
				} else {
					child := walk(item, maxChars, depth+1, stats)
					if existing, exists := result[rk]; !exists || existing != Redacted {
						result[rk] = child
					}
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
			if isSensitiveKey(k) || isSensitiveKey(rk) {
				stats.SensitiveKeysRedacted++
				result[rk] = Redacted
			} else {
				child := walk(v[k], maxChars, depth+1, stats)
				if existing, exists := result[rk]; !exists || existing != Redacted {
					result[rk] = child
				}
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
