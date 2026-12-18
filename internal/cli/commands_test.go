package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
)

func TestCollectDemoMarkdownAndJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"collect", "--demo", "pod/checkout-7d9b6-x2k9p", "-q"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("collect demo pod exited %d: stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected quiet stderr, got %q", stderr.String())
	}
	md := stdout.String()
	for _, want := range []string{"Kubix Incident Bundle", "checkout-7d9b6-x2k9p", "DATABASE_URL", "Best-effort redaction"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown bundle missing %q:\n%s", want, md)
		}
	}

	// Flags after positional target + JSON output + file output.
	outFile := filepath.Join(t.TempDir(), "bundle.json")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"collect", "deploy/checkout", "--demo", "--format", "json", "--out", outFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("collect demo deploy exited %d: stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout when --out is set, got %q", stdout.String())
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var parsed bundle.Bundle
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid bundle JSON: %v\n%s", err, string(raw))
	}
	if parsed.SchemaVersion != bundle.SchemaVersion || parsed.Target.Kind != "deployments" || parsed.Target.Name != "checkout" {
		t.Fatalf("unexpected bundle metadata: %+v", parsed)
	}
}

func TestCollectDemoNamespaceAndServiceAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect", "--demo", "-o", "md", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("namespace collect exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Namespace incident snapshot") {
		t.Fatalf("expected namespace snapshot:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "svc", "checkout", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("two-arg service collect exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Service routing investigation") {
		t.Fatalf("expected service investigation:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), Version) {
		t.Fatalf("version subcommand failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
}

func TestCollectUsageErrorsAndAskDemo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect", "--demo", "secret/my-secret"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for unsupported kind secret, got %d (%s)", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "deploy/checkout", "--container", "app"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for --container on deployment, got %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "pod/does-not-exist", "-q"}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for missing demo pod, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"ask", "--demo", "--no-model", "--format", "json", "why is checkout restarting?", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("ask demo exited %d: %s", code, stderr.String())
	}
	var askResp map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &askResp); err != nil {
		t.Fatalf("invalid ask JSON: %v\n%s", err, stdout.String())
	}
	if !strings.Contains(askResp["answer"].(string), "DATABASE_URL") {
		t.Fatalf("unexpected ask response: %+v", askResp)
	}
}
