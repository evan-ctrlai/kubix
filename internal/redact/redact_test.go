package redact

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactsCredentialsPreservingDiagnostics(t *testing.T) {
	original := `database connection failed password="super secret" token=abc123 Authorization: Bearer aaa.bbb.ccc uri=postgresql://alice:pass@db:5432/app api_key: "my-api-key" error=ECONNREFUSED`
	result := Text(original, 16000)
	for _, secret := range []string{"super secret", "abc123", "aaa.bbb.ccc", "alice:pass", "my-api-key"} {
		if strings.Contains(result, secret) {
			t.Errorf("secret leaked: %s", secret)
		}
	}
	if !strings.Contains(result, "ECONNREFUSED") || !strings.Contains(result, "db:5432/app") {
		t.Fatal("diagnostics lost")
	}
}

func TestRecursiveRedaction(t *testing.T) {
	result := Value(map[string]any{"client_secret": "s3cret", "rows": []any{map[string]any{"authorization": "anything", "message": "password=hidden OOMKilled"}}, "status": "CrashLoopBackOff"}, 16000)
	data, _ := json.Marshal(result)
	for _, secret := range []string{"s3cret", "anything", "hidden"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("secret leaked: %s", secret)
		}
	}
	if !strings.Contains(string(data), "OOMKilled") {
		t.Fatal("diagnosis lost")
	}
}

func TestPEMJWTAndTerminalControls(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\nabcdef\n-----END RSA PRIVATE KEY-----"
	if strings.Contains(Text(key, 20), "abcdef") {
		t.Fatal("PEM leaked")
	}
	if strings.Contains(Text("id=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJldmFuIn0.signature", 16000), "eyJ") {
		t.Fatal("JWT leaked")
	}
	if got := Text("\x1b[31mFailure\x1b[0m\x00", 100); got != "Failure" {
		t.Fatalf("escape stripping: %q", got)
	}
	if got := Text("\x1b]52;c;ZXhmaWw=\x07diagnostic", 100); got != "diagnostic" {
		t.Fatalf("OSC stripping: %q", got)
	}
}

func TestBoundsAndUnicode(t *testing.T) {
	if len([]rune(Text(strings.Repeat("界", 100), 10))) > 30 {
		t.Fatal("text not bounded")
	}
	items := make([]any, 150)
	if len(Value(items, 100).([]any)) != 100 {
		t.Fatal("list not bounded")
	}
}

func TestFastPathEdgeCases(t *testing.T) {
	// C1 control character (U+0085) must still be stripped via UTF-8 path.
	if got := Sanitize("hello\u0085world", 100); got != "helloworld" {
		t.Fatalf("C1 control survived: %q", got)
	}
	// Mixed-case auth headers and key-value secrets.
	if got := Text("HEADER: bEaReR secretTok123 CLIENT_SECRET=xyz999", 200); strings.Contains(got, "secretTok123") || strings.Contains(got, "xyz999") {
		t.Fatalf("mixed-case secret leaked: %q", got)
	}
	// NaN/Inf fall back cleanly without panicking; nil maps/slices stay nil.
	if got, ok := Value(math.NaN(), 100).(string); !ok || got != "NaN" {
		t.Fatalf("NaN fallback unexpected: %#v", got)
	}
	if got, ok := Value(math.Inf(1), 100).(string); !ok || got != "+Inf" {
		t.Fatalf("Inf fallback unexpected: %#v", got)
	}
	if got := Value(map[string]any(nil), 100); got != nil {
		t.Fatalf("nil map expected nil, got %#v", got)
	}
	if got := Value([]any(nil), 100); got != nil {
		t.Fatalf("nil slice expected nil, got %#v", got)
	}
	// Typed struct falls back to JSON normalization and redacts sensitive fields.
	type sample struct {
		Password string `json:"password"`
		Status   string `json:"status"`
	}
	got, ok := Value(sample{Password: "hunter2", Status: "Running"}, 100).(map[string]any)
	if !ok || got["password"] != Redacted || got["status"] != "Running" {
		t.Fatalf("typed struct normalization failed: %#v", got)
	}
}

func TestCloudSaaSTokensAndRedactionStats(t *testing.T) {
	// Assemble synthetic test fixtures dynamically so static secret scanners do not
	// mistake unit test strings for real credentials.
	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	gh := "ghp_" + "1234567890abcdefghijklmnop"
	ghpat := "github_pat_" + "11AAAAAA0123456789abcdefg"
	slack := "xoxb-" + "1234567890-abcdef123456"
	stripe := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv"
	google := "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"

	input := strings.Join([]string{
		"aws=" + aws,
		"gh=" + gh,
		"ghpat=" + ghpat,
		"slack=" + slack,
		"stripe=" + stripe,
		"google=" + google,
		"Cookie: session=abc123; csrf=xyz",
		"Set-Cookie: sid=deadbeef; HttpOnly",
		"https://bucket.s3.amazonaws.com/file?X-Amz-Signature=deadbeef1234&sig=secret999",
		"\x1b[31mwarn\x1b[0m",
	}, "\n")
	out, stats := TextWithStats(input, 16000)
	for _, secret := range []string{
		aws, gh, ghpat, slack, stripe, google,
		"session=abc123",
		"sid=deadbeef",
		"deadbeef1234",
		"secret999",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("cloud/SaaS secret leaked: %s\nin output:\n%s", secret, out)
		}
	}
	if stats.SecretsRedacted < 9 {
		t.Fatalf("expected >= 9 secrets counted, got %+v", stats)
	}
	if stats.ControlsStripped < 2 {
		t.Fatalf("expected >= 2 ANSI controls counted, got %+v", stats)
	}

	_, valStats := ValueWithStats(map[string]any{
		"api_key":    "raw-val",
		"cookie":     "sid=abc",
		"set-cookie": "csrf=def",
		"note":       gh,
	}, 1000)
	if valStats.SensitiveKeysRedacted != 3 || valStats.SecretsRedacted != 1 || valStats.Total() != 4 {
		t.Fatalf("unexpected ValueWithStats counts: %+v", valStats)
	}
	// Ensure anchored sig= does not false-positive on words like design= or assign=.
	if got := Text("design=clean assign=ok ?sig=secret123", 200); !strings.Contains(got, "design=clean") || !strings.Contains(got, "assign=ok") || strings.Contains(got, "secret123") {
		t.Fatalf("sig= anchoring failed: %q", got)
	}
}

func BenchmarkRedactTextPlain(b *testing.B) {
	sample := "2026-12-17T22:41:02Z INFO server listening on :8080 namespace=kubix-test-alpha pod=orders-web ready=1/1"
	b.ReportAllocs()
	for b.Loop() {
		_ = Text(sample, 16000)
	}
}

func TestC1ControlAndContainsFoldASCIINonLetter(t *testing.T) {
	out, st := TextWithStats("ok\u0085next", 100)
	if out != "oknext" || st.ControlsStripped != 1 {
		t.Fatalf("C1 control not stripped cleanly: %q %+v", out, st)
	}
	if containsFoldASCII("?token=abc", "_token=") {
		t.Fatal("containsFoldASCII matched '?' against '_'")
	}
}

func TestTextFlagTableExhaustiveBoundaries(t *testing.T) {
	for b := 0; b < 256; b++ {
		flags := textFlagTable[b]
		wantCtrl := (b < 32 && b != '\n' && b != '\t') || b == 127
		if gotCtrl := flags&flagCtrl != 0; gotCtrl != wantCtrl {
			t.Fatalf("byte 0x%02x flagCtrl = %v, want %v", b, gotCtrl, wantCtrl)
		}
		wantEsc := b == '\x1b'
		if gotEsc := flags&flagEsc != 0; gotEsc != wantEsc {
			t.Fatalf("byte 0x%02x flagEsc = %v, want %v", b, gotEsc, wantEsc)
		}
		if b >= 0x80 && flags != 0 {
			t.Fatalf("non-ASCII byte 0x%02x unexpectedly set table flags %#x", b, flags)
		}
	}

	// Verify exact ASCII & UTF-8 C1 control boundaries (U+007E..U+00C0) plus truncated 0xC2.
	cases := []struct {
		name     string
		in       string
		wantOut  string
		wantCtrl bool
		stripped int
	}{
		{name: "tilde-preserved", in: "a~b", wantOut: "a~b", wantCtrl: false, stripped: 0},
		{name: "tab-newline-preserved", in: "a\tb\nc", wantOut: "a\tb\nc", wantCtrl: false, stripped: 0},
		{name: "cr-stripped", in: "a\rb", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "nul-stripped", in: "a\x00b", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "del-0x7f-stripped", in: "a\x7fb", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "c1-first-u0080-stripped", in: "a\u0080b", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "c1-nel-u0085-stripped", in: "a\u0085b", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "c1-last-u009f-stripped", in: "a\u009fb", wantOut: "ab", wantCtrl: true, stripped: 1},
		{name: "nbsp-u00a0-preserved", in: "a\u00a0b", wantOut: "a\u00a0b", wantCtrl: false, stripped: 0},
		{name: "middot-u00b7-preserved", in: "a·b", wantOut: "a·b", wantCtrl: false, stripped: 0},
		{name: "latin-u00c0-preserved", in: "a\u00c0b", wantOut: "a\u00c0b", wantCtrl: false, stripped: 0},
		{name: "truncated-0xc2-safe", in: "abc\xc2", wantOut: "abc\xc2", wantCtrl: false, stripped: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanTextFlags(tc.in)&flagCtrl != 0; got != tc.wantCtrl {
				t.Fatalf("scanTextFlags(%q) flagCtrl = %v, want %v", tc.in, got, tc.wantCtrl)
			}
			if got := hasControlChar(tc.in); got != tc.wantCtrl {
				t.Fatalf("hasControlChar(%q) = %v, want %v", tc.in, got, tc.wantCtrl)
			}
			out, st := TextWithStats(tc.in, 100)
			if out != tc.wantOut || st.ControlsStripped != tc.stripped {
				t.Fatalf("TextWithStats(%q) = (%q, %+v), want (%q, stripped=%d)", tc.in, out, st, tc.wantOut, tc.stripped)
			}
		})
	}

	// ANSI escape preceding start-of-string signed URL param must still scrub the value.
	out, st := TextWithStats("\x1b[31msig=deadbeef1234", 100)
	if out != "sig=[REDACTED]" || st.ControlsStripped != 1 || st.SecretsRedacted != 1 {
		t.Fatalf("ANSI + leading sig= redaction failed: %q %+v", out, st)
	}
}

func TestContainsFoldASCIIAndKeywordPunctuationBoundaries(t *testing.T) {
	// ASCII punctuation pairs separated by exactly 32 ('a'-'A') must never fold into each other.
	nonFoldingPairs := [][2]string{
		{"@", "`"},
		{"[", "{"},
		{"\\", "|"},
		{"]", "}"},
		{"^", "~"},
		{"?", "_"},
	}
	for _, pair := range nonFoldingPairs {
		a, b := pair[0], pair[1]
		if containsFoldASCII(a+"x", b+"x") || containsFoldASCII(b+"x", a+"x") {
			t.Fatalf("containsFoldASCII falsely folded punctuation at offset 0: %q vs %q", a, b)
		}
		if containsFoldASCII("p"+a+"x", "p"+b+"x") || containsFoldASCII("p"+b+"x", "p"+a+"x") {
			t.Fatalf("containsFoldASCII falsely folded punctuation at offset >0: %q vs %q", a, b)
		}
		if hasFoldAt(a+"x", 0, b+"x") || hasFoldAt(b+"x", 0, a+"x") {
			t.Fatalf("hasFoldAt falsely folded punctuation: %q vs %q", a, b)
		}
	}

	// Basic edge cases for containsFoldASCII.
	if !containsFoldASCII("anything", "") || containsFoldASCII("ab", "abc") {
		t.Fatal("containsFoldASCII length edge case failed")
	}
	if !containsFoldASCII("xxBeArEryy", "bearer") || !containsFoldASCII("BaSiC", "basic") {
		t.Fatal("containsFoldASCII missed mixed-case ASCII match")
	}

	// scanSensitiveKeywords boundaries: true positives and near-miss lookalikes.
	for _, yes := range []string{"PASS", "pwd", "MySecret", "xToken", "AUTH", "Creds", "api_Key", "Set-Cookie"} {
		kw, ck := scanSensitiveKeywords(yes)
		if !kw {
			t.Fatalf("scanSensitiveKeywords(%q) missed keyword", yes)
		}
		if (yes == "Set-Cookie") != ck {
			t.Fatalf("scanSensitiveKeywords(%q) cookie=%v", yes, ck)
		}
	}
	for _, no := range []string{"pas", "pw", "secre", "toke", "aut", "cre", "ke", "cooki", "status=200"} {
		kw, ck := scanSensitiveKeywords(no)
		if kw || ck {
			t.Fatalf("scanSensitiveKeywords(%q) false positive: kw=%v ck=%v", no, kw, ck)
		}
	}
}

func BenchmarkRedactTextSecrets(b *testing.B) {
	sample := "\x1b[31mERROR\x1b[0m db connect failed password=\"super secret\" token=abc123 Authorization: Bearer aaa.bbb.ccc uri=postgresql://alice:pass@db:5432/app jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJldmFuIn0.signature"
	b.ReportAllocs()
	for b.Loop() {
		_ = Text(sample, 16000)
	}
}

func BenchmarkRedactValueMap(b *testing.B) {
	payload := map[string]any{
		"name":       "payments-multi-6d4b9475c5-77rcg",
		"namespace":  "kubix-test-alpha",
		"status":     "CrashLoopBackOff",
		"created_at": "2026-12-17T22:10:00Z",
		"containers": []any{
			map[string]any{"name": "api", "kind": "regular", "image": "busybox:1.37", "ready": true, "restart_count": 0},
			map[string]any{"name": "metrics-sidecar", "kind": "regular", "image": "busybox:1.37", "ready": false, "restart_count": 14, "state": map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff"}}},
		},
		"conditions": []any{
			map[string]any{"type": "Initialized", "status": "True", "reason": "", "message": ""},
			map[string]any{"type": "Ready", "status": "False", "reason": "ContainersNotReady", "message": "containers with unready status: [metrics-sidecar]"},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = Value(payload, 16000)
	}
}

func TestRedactionAdversarialBypasses(t *testing.T) {
	// ANSI/NUL split inside map key must still trigger sensitive-key redaction,
	// and a colliding non-sensitive key must never overwrite a redacted entry.
	v := Value(map[string]any{
		"pass\x1b[31mword": "raw-map-secret",
		"tok\x00en":        "raw-tok-secret",
		"password":         "raw-pw",
	}, 1000)
	encoded, _ := json.Marshal(v)
	for _, s := range []string{"raw-map-secret", "raw-tok-secret", "raw-pw"} {
		if strings.Contains(string(encoded), s) {
			t.Fatalf("split-key bypass leaked %q: %s", s, string(encoded))
		}
	}

	// Non-CSI ESC sequences glued onto secrets must be stripped before boundary checks.
	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	gh := "ghp_" + "1234567890abcdefghijklmnop"
	if got := Text("\x1bc"+aws, 200); strings.Contains(got, aws) {
		t.Fatalf("RIS ESC glued before AWS key leaked secret: %q", got)
	}
	if got := Text("\x1b(B"+gh, 200); strings.Contains(got, gh) {
		t.Fatalf("charset ESC glued before GitHub token leaked secret: %q", got)
	}

	// ST-terminated OSC sequences must not swallow diagnostics between them.
	if got := Text("\x1b]0;a\x1b\\FATAL: OOMKilled\x1b]0;b\x1b\\", 200); !strings.Contains(got, "OOMKilled") {
		t.Fatalf("greedy OSC stripped diagnostic between ST sequences: %q", got)
	}

	// JSON-escaped key/value pairs, escaped quotes inside values, and private_key=.
	jsonEsc := `{"msg":"{\"password\":\"json-esc-secret\",\"token\":\"json-tok-999\"}"}`
	if got := Text(jsonEsc, 500); strings.Contains(got, "json-esc-secret") || strings.Contains(got, "json-tok-999") {
		t.Fatalf("JSON-escaped secret leaked: %q", got)
	}
	if got := Text(`password="abc\"tail-secret"`, 200); strings.Contains(got, "tail-secret") {
		t.Fatalf("escaped quote truncated password redaction: %q", got)
	}
	if got := Text("private_key=rawprivkey123", 200); strings.Contains(got, "rawprivkey123") {
		t.Fatalf("private_key= secret leaked: %q", got)
	}

	// Unicode simple case folding parity with Go RE2 (?i) for U+017F (ſ) and U+212A (K).
	if got := Text("Ba\u017fic dXNlcjpwYXNz to\u212aen=uni-secret", 200); strings.Contains(got, "dXNlcjpwYXNz") || strings.Contains(got, "uni-secret") {
		t.Fatalf("Unicode fold bypass leaked secret: %q", got)
	}
	if got := Text("\u017fig=uni-sig-secret", 200); strings.Contains(got, "uni-sig-secret") {
		t.Fatalf("Unicode fold signed URL prefix leaked secret: %q", got)
	}
	if m, ok := Value(map[string]any{"to\u212aen": "uni-map-secret"}, 200).(map[string]any); !ok || m["to\u212aen"] != Redacted {
		t.Fatalf("Unicode fold map key leaked secret: %#v", m)
	}

	// Stats must not double-count overlapping rules or already-redacted placeholders.
	cookieOut, cookieStats := TextWithStats("Cookie: sid=abc123", 200)
	if cookieStats.SecretsRedacted != 1 {
		t.Fatalf("Cookie header double-counted: %q %+v", cookieOut, cookieStats)
	}
	if _, pass2 := TextWithStats(cookieOut, 200); pass2.SecretsRedacted != 0 {
		t.Fatalf("already-redacted Cookie incremented stats: %+v", pass2)
	}
	tokOut, tokStats := TextWithStats("https://example.com/p?access_token=abc123", 200)
	if tokStats.SecretsRedacted != 1 {
		t.Fatalf("access_token query param double-counted: %q %+v", tokOut, tokStats)
	}
	if _, pass2 := TextWithStats(tokOut, 200); pass2.SecretsRedacted != 0 {
		t.Fatalf("already-redacted access_token incremented stats: %+v", pass2)
	}
}

func TestKeyValueEscapedQuotesAndTrailingBackslash(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		secret   string
		preserve string
	}{
		{
			name:     "quoted-escaped-inner-quote",
			input:    `password="in\"secret-val" diag="OOMKilled"`,
			secret:   "secret-val",
			preserve: `diag="OOMKilled"`,
		},
		{
			name:     "quoted-trailing-literal-backslash",
			input:    `{"password":"end\\","diag":"OOMKilled"}`,
			secret:   "end",
			preserve: `"diag":"OOMKilled"`,
		},
		{
			name:     "nested-json-escaped-inner-quote",
			input:    `{"msg":"{\"password\":\"in\\\"nested-secret\",\"diag\":\"OOMKilled\"}"}`,
			secret:   "nested-secret",
			preserve: `\"diag\":\"OOMKilled\"`,
		},
		{
			name:     "nested-json-trailing-literal-backslash",
			input:    `{"msg":"{\"password\":\"end\\\\\",\"diag\":\"OOMKilled\"}"}`,
			secret:   "end",
			preserve: `\"diag\":\"OOMKilled\"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Text(tc.input, 500)
			if strings.Contains(got, tc.secret) {
				t.Errorf("secret %q leaked: %s", tc.secret, got)
			}
			if !strings.Contains(got, tc.preserve) {
				t.Errorf("adjacent diagnostic %q was erased or corrupted: %s", tc.preserve, got)
			}
		})
	}
}

func TestBoundWithFlagAndTextWithStatsIdempotency(t *testing.T) {
	// Exact fuzz regression plus boundary cases around truncation marker lengths
	// and truncation-induced secret/placeholder boundaries.
	cases := []struct {
		name     string
		in       string
		maxChars int
		wantOut  string
		wantSpec bool // whether to assert exact wantOut
	}{
		{name: "akia-21-at-20", in: "AKIA00000000000000000", maxChars: 20, wantOut: "AKIA0000\n[TRUNCATED]", wantSpec: true},
		{name: "akia-word-boundary-at-budget", in: "AKIA00000000000000000xxxxxxxxxxxx", maxChars: 32, wantOut: "[REDACTED]\n[TRUNCATED]", wantSpec: true},
		{name: "max-zero-nonempty", in: "AKIA00000000000000000", maxChars: 0, wantOut: "", wantSpec: true},
		{name: "max-zero-empty", in: "", maxChars: 0, wantOut: "", wantSpec: true},
		{name: "max-below-marker-1", in: "AKIA00000000000000000", maxChars: 1, wantOut: "", wantSpec: true},
		{name: "max-below-marker-10", in: "AKIA00000000000000000", maxChars: 10, wantOut: "", wantSpec: true},
		{name: "max-exact-marker-11", in: "AKIA00000000000000000", maxChars: 11, wantOut: "[TRUNCATED]", wantSpec: true},
		{name: "max-exact-line-marker-12", in: "AKIA00000000000000000", maxChars: 12, wantOut: "[TRUNCATED]", wantSpec: true},
		{name: "max-just-above-line-marker-13", in: "AKIA00000000000000000", maxChars: 13, wantOut: "A\n[TRUNCATED]", wantSpec: true},
		{name: "short-fits-within-small-max", in: "hello", maxChars: 5, wantOut: "hello", wantSpec: true},
		{name: "utf8-exact-rune-fit", in: strings.Repeat("界", 10), maxChars: 10, wantOut: strings.Repeat("界", 10), wantSpec: true},
		{name: "utf8-over-small-max", in: strings.Repeat("界", 11), maxChars: 10, wantOut: "", wantSpec: true},
		{name: "utf8-over-marker-11", in: strings.Repeat("界", 12), maxChars: 11, wantOut: "[TRUNCATED]", wantSpec: true},
		{name: "utf8-bounded-with-marker", in: strings.Repeat("界", 15), maxChars: 14, wantOut: "界界\n[TRUNCATED]", wantSpec: true},
		{name: "dangling-password-before-marker", in: "1234567890 password=secret1234567890     ", maxChars: 32, wantOut: "1234567890 password\n[TRUNCATED]", wantSpec: true},
		{name: "dangling-cookie-before-marker", in: "12345678901 cookie: secret1234567890\nmore", maxChars: 31, wantOut: "12345678901 cookie\n[TRUNCATED]", wantSpec: true},
		{name: "cut-inside-redacted-placeholder", in: "123456 password=secret trailing text", maxChars: 30, wantOut: "123456 password\n[TRUNCATED]", wantSpec: true},
		{name: "ansi-formed-unicode-fold-sig", in: "\xc5\x1b[0m\xbf" + "ig=secret", maxChars: 100, wantOut: "\u017fig=[REDACTED]", wantSpec: true},
		{name: "real-aws-key-at-20", in: "AKIA" + "IOSFODNN7EXAMPLE", maxChars: 20, wantOut: "[REDACTED]", wantSpec: true},
		{name: "real-aws-key-with-tail-at-20", in: "AKIA" + "IOSFODNN7EXAMPLE extra stuff", maxChars: 20, wantOut: "[TRUNCATED]", wantSpec: true},
		{name: "signed-url-slash-before-url-creds", in: "A://0:&sig=/\"@", maxChars: -1, wantOut: "A://[REDACTED]@", wantSpec: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out1, _ := TextWithStats(tc.in, tc.maxChars)
			if tc.wantSpec && out1 != tc.wantOut {
				t.Fatalf("TextWithStats(%q, %d) = %q, want %q", tc.in, tc.maxChars, out1, tc.wantOut)
			}
			if tc.maxChars >= 0 && utf8.RuneCountInString(out1) > tc.maxChars {
				t.Fatalf("output %q has %d runes > maxChars %d", out1, utf8.RuneCountInString(out1), tc.maxChars)
			}
			if utf8.ValidString(tc.in) && !utf8.ValidString(out1) {
				t.Fatalf("valid UTF-8 input produced invalid UTF-8 output %q", out1)
			}
			out2, stats2 := TextWithStats(out1, tc.maxChars)
			if out2 != out1 {
				t.Fatalf("non-idempotent TextWithStats(%q, %d): pass1=%q pass2=%q", tc.in, tc.maxChars, out1, out2)
			}
			if stats2 != (Stats{}) {
				t.Fatalf("second pass mutated stats for %q (maxChars=%d): %+v", out1, tc.maxChars, stats2)
			}
		})
	}
}

func FuzzRedactTextWithStats(f *testing.F) {
	f.Add("", 16000)
	f.Add("abc\xc2", 100)
	f.Add("\x1b[31msig=deadbeef1234\x1b[0m", 100)
	f.Add("\x1bcAKIAIOSFODNN7EXAMPLE", 100)
	f.Add("\x1b]0;a\x1b\\keep\x1b]0;b\x1b\\", 100)
	f.Add(`{"msg":"{\"password\":\"abc\\\"def\",\"token\":\"tok\"}"}`, 128)
	f.Add(`password="a\"b" Cookie: s=1&X-Amz-Signature=deadbeef`, 64)
	f.Add("Authorization: Bearer tok123\u0085\u009f", 20)
	f.Add("https://user:pass@db:5432/app?sig=abc&access_token=xyz", 0)
	f.Add("Ba\u017fic dXNlcjpwYXNz to\u212aen=secret", 100)
	f.Add("AKIA00000000000000000", 20)
	f.Add("AKIA00000000000000000", 12)
	f.Add("AKIA00000000000000000", 11)
	f.Add("AKIA00000000000000000", 10)
	f.Add("AKIA00000000000000000", 0)
	f.Add("AKIA00000000000000000xxxxxxxxxxxx", 32)
	f.Add("1234567890 password=secret1234567890     ", 32)
	f.Add("12345678901 cookie: secret1234567890\nmore", 31)
	f.Add("123456 password=secret trailing text", 30)
	f.Add("A://0:&sig=/\"@", -1)

	f.Fuzz(func(t *testing.T, s string, maxChars int) {
		if maxChars < -1 {
			maxChars = -1
		} else if maxChars > 4096 {
			maxChars = maxChars % 4097
		}
		out1, _ := TextWithStats(s, maxChars)
		if maxChars >= 0 && utf8.RuneCountInString(out1) > maxChars {
			t.Fatalf("TextWithStats(%q, %d) exceeded maxChars: %d runes in %q", s, maxChars, utf8.RuneCountInString(out1), out1)
		}
		out2, stats2 := TextWithStats(out1, maxChars)
		if out2 != out1 {
			t.Fatalf("non-idempotent TextWithStats(%q, %d): pass1=%q pass2=%q", s, maxChars, out1, out2)
		}
		if stats2 != (Stats{}) {
			t.Fatalf("second pass mutated stats for TextWithStats(%q, %d): out=%q stats2=%+v", s, maxChars, out1, stats2)
		}
		if hasControlChar(out1) {
			t.Fatalf("control char survived in %q (from %q)", out1, s)
		}
		if strings.IndexByte(out1, '\x1b') >= 0 {
			t.Fatalf("ESC survived in %q (from %q)", out1, s)
		}
		if utf8.ValidString(s) && !utf8.ValidString(out1) {
			t.Fatalf("valid UTF-8 input %q produced invalid UTF-8 %q", s, out1)
		}
	})
}
