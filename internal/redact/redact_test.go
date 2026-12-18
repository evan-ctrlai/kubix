package redact

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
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
