package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/evan-ctrlai/kubix/internal/agent"
	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

// extractSubcommand finds the first non-flag token if it matches a known CLI
// subcommand ("collect", "investigate", "ask", "version") and returns the
// canonical command name along with the remaining arguments.
func extractSubcommand(args []string) (string, []string) {
	valueFlags := map[string]bool{
		"-context": true, "--context": true,
		"-kubeconfig": true, "--kubeconfig": true,
		"-namespace": true, "--namespace": true, "-n": true,
		"-model-url": true, "--model-url": true,
		"-model": true, "--model": true,
		"-model-timeout": true, "--model-timeout": true,
		"-investigation-timeout": true, "--investigation-timeout": true,
		"-format": true, "--format": true, "-o": true,
		"-out": true, "--out": true,
		"-container": true, "--container": true,
		"-target": true, "--target": true,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", args
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				i++
			}
			continue
		}
		switch arg {
		case "collect", "investigate":
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return "collect", rest
		case "ask":
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return "ask", rest
		case "mcp":
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return "mcp", rest
		case "version":
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return "version", rest
		default:
			return "", args
		}
	}
	return "", args
}

// reorderSubcommandArgs moves flags that appear after positional arguments
// ahead of positional arguments so both `kubix collect -n prod deploy/api` and
// `kubix collect deploy/api -n prod --format json` work naturally.
func reorderSubcommandArgs(args []string, fs *flag.FlagSet) []string {
	type boolFlag interface{ IsBoolFlag() bool }
	isBool := func(name string) bool {
		if name == "h" || name == "help" {
			return true
		}
		f := fs.Lookup(name)
		if f == nil {
			return false
		}
		bf, ok := f.Value.(boolFlag)
		return ok && bf.IsBoolFlag()
	}
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			if strings.Contains(arg, "=") {
				continue
			}
			name := strings.TrimLeft(arg, "-")
			if !isBool(name) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, arg)
	}
	out := make([]string, 0, len(flagArgs)+len(posArgs))
	out = append(out, flagArgs...)
	out = append(out, posArgs...)
	return out
}

func printUsage(output io.Writer, command string) {
	switch command {
	case "collect":
		fmt.Fprintln(output, "Kubix collect - capture a bounded, redacted Kubernetes incident bundle\n\nUsage:\n  kubix collect [flags] [kind/name | kind name]\n\nExamples:\n  kubix collect -n prod deploy/payments\n  kubix collect -n prod pod/checkout-7d9b6-x2k9p --format json\n  kubix collect -n prod\n  kubix collect --demo pod/checkout-7d9b6-x2k9p\n\nFlags:")
	case "ask":
		fmt.Fprintln(output, "Kubix ask - ask one read-only question grounded in Kubernetes evidence\n\nUsage:\n  kubix ask [flags] \"<question>\"\n\nExamples:\n  kubix ask -n prod \"why is checkout-api restarting?\"\n  kubix ask --target pod/orders-web -n prod \"is this pod healthy?\"\n\nFlags:")
	case "mcp":
		fmt.Fprintln(output, "Kubix mcp - local, pinned, strictly read-only stdio MCP server\n\nUsage:\n  kubix mcp --context <name> [-n <ns> | -A]\n  kubix mcp --demo\n\nFlags:")
	default:
		fmt.Fprintln(output, "Kubix - read-only Kubernetes investigation TUI, CLI, and MCP engine\n\nUsage:\n  kubix [flags]                         Launch the interactive TUI\n  kubix collect [flags] [target]        Capture a redacted incident bundle (md/json)\n  kubix ask [flags] \"<question>\"        Ask one read-only question\n  kubix mcp --context <ctx> [flags]     Run the local read-only stdio MCP server\n  kubix version                         Print build version\n\nFlags:")
	}
}

// ParseTargetRef normalizes kubectl-style target references (`deploy/payments`,
// `po checkout-1`, `svc/orders`, `node/worker-1`, `ns/prod`) into a core.ResourceRef.
func ParseTargetRef(args []string, defaultNamespace string) (core.ResourceRef, error) {
	if len(args) == 0 {
		name := defaultNamespace
		if name == "" {
			name = "all-namespaces"
		}
		return core.ResourceRef{Kind: "namespace", Namespace: defaultNamespace, Name: name}, nil
	}
	var rawKind, name string
	if len(args) == 1 {
		parts := strings.SplitN(args[0], "/", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return core.ResourceRef{}, fmt.Errorf("invalid target %q: expected kind/name (e.g. pod/my-pod, deploy/my-app, svc/my-svc, node/my-node)", args[0])
		}
		rawKind, name = parts[0], parts[1]
	} else if len(args) == 2 {
		rawKind, name = args[0], args[1]
	} else {
		return core.ResourceRef{}, errors.New("expected at most one target (kind/name or kind name)")
	}
	kind, err := normalizeTargetKind(rawKind)
	if err != nil {
		return core.ResourceRef{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return core.ResourceRef{}, errors.New("target resource name cannot be empty")
	}
	ref := core.ResourceRef{Kind: kind, Namespace: defaultNamespace, Name: name}
	if kind == "nodes" {
		ref.Namespace = ""
	} else if kind == "namespace" {
		ref.Namespace = name
	}
	return ref, nil
}

func normalizeTargetKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "po", "pod", "pods":
		return "pods", nil
	case "deploy", "deployment", "deployments":
		return "deployments", nil
	case "sts", "statefulset", "statefulsets":
		return "statefulsets", nil
	case "ds", "daemonset", "daemonsets":
		return "daemonsets", nil
	case "job", "jobs":
		return "jobs", nil
	case "svc", "service", "services":
		return "services", nil
	case "no", "node", "nodes":
		return "nodes", nil
	case "ns", "namespace", "namespaces":
		return "namespace", nil
	default:
		return "", fmt.Errorf("unsupported target kind %q (supported: pod, deployment, statefulset, daemonset, job, service, node, namespace)", raw)
	}
}

func runCollect(ctx context.Context, opts Options, backend core.Backend, stdout, stderr io.Writer) int {
	collector, ok := backend.(core.ResourceCollector)
	if !ok {
		fmt.Fprintln(stderr, "Active backend does not support captured incident bundles.")
		return 1
	}
	target, err := ParseTargetRef(opts.Args, backend.Namespace())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if opts.Container != "" && target.Kind != "pods" {
		fmt.Fprintln(stderr, "--container is only supported when collecting a pod target")
		return 2
	}
	if target.Kind != "nodes" && target.Kind != "namespace" && target.Namespace == "" {
		fmt.Fprintln(stderr, "a namespace is required for this target; pass -n <namespace>")
		return 2
	}

	collectCtx, cancel := context.WithTimeout(ctx, opts.InvestigationTimeout)
	defer cancel()
	onEvent := func(msg string) {
		if !opts.Quiet {
			fmt.Fprintln(stderr, "· "+msg)
		}
	}
	inv := collector.CollectInvestigation(collectCtx, target, opts.Container, onEvent)
	b := bundle.Build(inv, Version, opts.Demo)
	outcome := core.EvaluateInvestigationOutcome(b.Investigation)
	if collectCtx.Err() != nil {
		outcome = *core.OutcomeFromContextErr(collectCtx.Err())
		b.Investigation.Outcome = outcome.Clone()
	}

	var output []byte
	if opts.Format == "json" {
		output, err = bundle.RenderJSON(b)
		if err != nil {
			fmt.Fprintf(stderr, "failed to encode bundle JSON: %v\n", err)
			return 1
		}
		output = append(output, '\n')
	} else {
		output = []byte(bundle.RenderMarkdown(b, opts.Verbose))
	}

	if !outcome.Usable {
		if strings.TrimSpace(opts.OutPath) == "" {
			if _, werr := stdout.Write(output); werr != nil {
				fmt.Fprintf(stderr, "failed to write output: %v\n", werr)
			}
		}
		if outcome.Message != "" {
			fmt.Fprintln(stderr, redact.Text(outcome.Message, 1000))
		}
		if outcome.Status == core.StatusInvalid {
			return 2
		}
		return 1
	}

	if err := writeCLIOutput(opts.OutPath, output, stdout); err != nil {
		fmt.Fprintf(stderr, "failed to write output: %v\n", err)
		return 1
	}
	return 0
}

func runAsk(ctx context.Context, opts Options, backend core.Backend, settings config.ModelSettings, stdout, stderr io.Writer) int {
	if opts.NoModel {
		settings.BaseURL = ""
	}
	var selected *core.ResourceRef
	if strings.TrimSpace(opts.Target) != "" {
		ref, err := ParseTargetRef([]string{opts.Target}, backend.Namespace())
		if err != nil {
			fmt.Fprintln(stderr, redact.Text(err.Error(), 1000))
			return 2
		}
		selected = &ref
	}
	question := agent.SanitizeQuestion(strings.Join(opts.Args, " "))
	if question == "" {
		fmt.Fprintln(stderr, "a question is required")
		return 2
	}
	investigator := agent.New(backend, settings, opts.Demo)
	defer investigator.Close()

	onEvent := func(msg string) {
		if !opts.Quiet {
			fmt.Fprintln(stderr, "· "+redact.Text(msg, 500))
		}
	}
	answer := investigator.Ask(ctx, question, selected, onEvent)
	sanitizedQuestion := answer.Question
	if sanitizedQuestion == "" {
		sanitizedQuestion = question
	}
	outcome := answer.Outcome
	if ctx.Err() != nil && outcome.Status != core.StatusCanceled && outcome.Status != core.StatusTimedOut {
		outcome = *core.OutcomeFromContextErr(ctx.Err())
	}

	var output []byte
	var err error
	if opts.Format == "json" {
		envelope := map[string]any{
			"question":  sanitizedQuestion,
			"context":   backend.ContextName(),
			"namespace": backend.Namespace(),
			"target":    selected,
			"answer":    answer.Text,
			"resources": answer.Resources,
			"evidence":  answer.Evidence,
			"outcome":   outcome,
		}
		if answer.Investigation != nil {
			envelope["investigation"] = answer.Investigation
		}
		output, err = json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "failed to encode JSON response: %v\n", err)
			return 1
		}
		output = append(output, '\n')
	} else {
		output = []byte(strings.TrimRight(answer.Text, "\n") + "\n")
	}

	if outcome.Status == core.StatusInvalid {
		if outcome.Message != "" {
			fmt.Fprintln(stderr, redact.Text(outcome.Message, 1000))
		} else {
			fmt.Fprintln(stderr, redact.Text(answer.Text, 1000))
		}
		return 2
	}
	if !outcome.Usable {
		if strings.TrimSpace(opts.OutPath) == "" {
			if _, werr := stdout.Write(output); werr != nil {
				fmt.Fprintf(stderr, "failed to write output: %v\n", werr)
			}
		}
		if outcome.Message != "" {
			fmt.Fprintln(stderr, redact.Text(outcome.Message, 1000))
		}
		return 1
	}

	if err := writeCLIOutput(opts.OutPath, output, stdout); err != nil {
		fmt.Fprintf(stderr, "failed to write output: %v\n", err)
		return 1
	}
	return 0
}

func hasCapturedObservation(inv *core.Investigation) bool {
	return core.EvaluateInvestigationOutcome(inv).Usable
}

func writeCLIOutput(path string, data []byte, stdout io.Writer) error {
	if strings.TrimSpace(path) == "" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0600)
}
