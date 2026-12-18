package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestFlags(t *testing.T) {
	var out bytes.Buffer
	o, err := Parse([]string{"--demo"}, &out)
	if err != nil || !o.Demo || o.Namespace != "default" {
		t.Fatal(o, err)
	}
	o, err = Parse([]string{"-A", "--context", "prod"}, &out)
	if err != nil || o.Namespace != "" || o.Context != "prod" {
		t.Fatal(o, err)
	}
	if _, err = Parse([]string{"-A", "-n", "demo"}, &out); err == nil {
		t.Fatal("accepted conflicting scope")
	}
	if _, err = Parse([]string{"unexpected"}, &out); err == nil {
		t.Fatal("accepted positional argument")
	}
	for _, args := range [][]string{{"--namespace", ""}, {"--namespace="}, {"-n", " "}} {
		if _, err = Parse(args, &out); err == nil {
			t.Fatalf("empty namespace expanded scope: %q", args)
		}
	}
}

func TestLocalModelTimeoutFlags(t *testing.T) {
	var out bytes.Buffer
	opts, err := Parse([]string{"--model-timeout", "300s", "--investigation-timeout", "360s"}, &out)
	if err != nil || opts.ModelTimeout != 5*time.Minute || opts.InvestigationTimeout != 6*time.Minute {
		t.Fatalf("local inference deadlines not preserved: %+v %v", opts, err)
	}
	for _, args := range [][]string{
		{"--model-timeout", "0s"},
		{"--model-timeout", "-1s"},
		{"--model-timeout", "300s"},
		{"--investigation-timeout", "0s"},
		{"--model-timeout", "invalid"},
	} {
		if Run(args, &out, &out) != 2 {
			t.Fatalf("invalid deadlines were not rejected before cluster startup: %v", args)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	var out, errout bytes.Buffer
	if Run([]string{"--version"}, &out, &errout) != 0 || !strings.Contains(out.String(), "(Go)") {
		t.Fatal(out.String(), errout.String())
	}
	prevVer, prevCommit, prevDate := Version, Commit, Date
	defer func() { Version, Commit, Date = prevVer, prevCommit, prevDate }()
	Version, Commit, Date = "0.3.0", "abc1234", "2026-12-17T00:00:00Z"
	out.Reset()
	if Run([]string{"--version"}, &out, &errout) != 0 || !strings.Contains(out.String(), "kubix 0.3.0 (Go, commit abc1234, built 2026-12-17T00:00:00Z)") {
		t.Fatalf("unexpected ldflags version output: %q", out.String())
	}
	out.Reset()
	if Run([]string{"--help"}, &out, &errout) != 0 || !strings.Contains(out.String(), "--demo") && !strings.Contains(out.String(), "-demo") {
		t.Fatal(out.String(), errout.String())
	}
}

func TestNamespaceExplicitFlagPreserved(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"--demo"}, {"-A"}} {
		o, err := Parse(args, &out)
		if err != nil || o.NamespaceExplicit {
			t.Fatalf("unexpected explicit namespace %+v %v", o, err)
		}
	}
	for _, args := range [][]string{{"-n", "default"}, {"--namespace=apps"}} {
		o, err := Parse(args, &out)
		if err != nil || !o.NamespaceExplicit {
			t.Fatalf("lost explicit namespace %+v %v", o, err)
		}
	}
}

func TestFlagErrorsWriteOnlyToStderr(t *testing.T) {
	errorCases := []struct {
		name     string
		args     []string
		wantText string
	}{
		{name: "mcp-unknown-flag", args: []string{"mcp", "--bogus"}, wantText: "bogus"},
		{name: "mcp-demo-unknown-flag", args: []string{"mcp", "--demo", "--bogus"}, wantText: "bogus"},
		{name: "root-unknown-flag", args: []string{"--bogus"}, wantText: "bogus"},
		{name: "collect-unknown-flag", args: []string{"collect", "--bogus"}, wantText: "bogus"},
		{name: "invalid-duration-value", args: []string{"--model-timeout", "invalid"}, wantText: "model-timeout"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := RunWithIO(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v, got 0 (stderr=%q)", tc.args, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("expected 0 bytes on stdout for %v, got %q", tc.args, stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.wantText) {
				t.Fatalf("expected stderr to mention %q for %v, got %q", tc.wantText, tc.args, stderr.String())
			}
		})
	}

	helpCases := []struct {
		name     string
		args     []string
		wantText string
	}{
		{name: "root-help", args: []string{"--help"}, wantText: "Usage:"},
		{name: "root-short-help", args: []string{"-h"}, wantText: "Usage:"},
		{name: "mcp-help", args: []string{"mcp", "--help"}, wantText: "Kubix mcp"},
		{name: "version-help", args: []string{"version", "--help"}, wantText: "Usage: kubix version"},
	}
	for _, tc := range helpCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := RunWithIO(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("expected exit 0 for %v, got %d (stderr=%q)", tc.args, code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.wantText) {
				t.Fatalf("expected stdout help to contain %q for %v, got %q", tc.wantText, tc.args, stdout.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("expected 0 bytes on stderr for %v, got %q", tc.args, stderr.String())
			}
		})
	}
}
