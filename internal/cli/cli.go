// Package cli implements the executable's flags and startup wiring.
package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/evan-ctrlai/kubix/internal/agent"
	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/demo"
	"github.com/evan-ctrlai/kubix/internal/kube"
	"github.com/evan-ctrlai/kubix/internal/mcp"
	"github.com/evan-ctrlai/kubix/internal/tui"
)

// Build metadata overridden via -ldflags during tagged releases.
var (
	Version = "0.3.0-dev"
	Commit  = "none"
	Date    = "unknown"
)

func versionLine() string {
	if Commit != "" && Commit != "none" && Date != "" && Date != "unknown" {
		return fmt.Sprintf("kubix %s (Go, commit %s, built %s)", Version, Commit, Date)
	}
	return fmt.Sprintf("kubix %s (Go)", Version)
}

type Options struct {
	Command                                         string
	Args                                            []string
	Demo, AllNamespaces, Version                    bool
	NamespaceExplicit                               bool
	Verbose, Quiet, NoModel, AllowCurrentContext    bool
	Context, Namespace, Kubeconfig, ModelURL, Model string
	Format, OutPath, Container, Target              string
	ModelTimeout, InvestigationTimeout              time.Duration
}

func Parse(args []string, output io.Writer) (Options, error) {
	var opts Options
	command, rawArgs := extractSubcommand(args)
	opts.Command = command
	if command == "version" {
		if len(rawArgs) > 0 && (rawArgs[0] == "-h" || rawArgs[0] == "--help") {
			fmt.Fprintln(output, "Usage: kubix version\n\nPrint Kubix build version information.")
			return opts, flag.ErrHelp
		}
		if len(rawArgs) > 0 {
			return opts, errors.New("kubix version takes no arguments")
		}
		opts.Version = true
		return opts, nil
	}

	flags := flag.NewFlagSet("kubix", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.BoolVar(&opts.Demo, "demo", false, "Use the synthetic cluster and offline scripted investigator")
	flags.BoolVar(&opts.Version, "version", false, "Print version")
	flags.StringVar(&opts.Context, "context", "", "Kubeconfig context (does not change current-context)")
	flags.StringVar(&opts.Kubeconfig, "kubeconfig", "", "Path to kubeconfig")
	flags.StringVar(&opts.Namespace, "namespace", "default", "Namespace scope (defaults to selected context namespace)")
	flags.StringVar(&opts.Namespace, "n", "default", "Namespace scope (shorthand; defaults to selected context namespace)")
	flags.BoolVar(&opts.AllNamespaces, "all-namespaces", false, "Allow reads across namespaces")
	flags.BoolVar(&opts.AllNamespaces, "A", false, "Allow reads across namespaces (shorthand)")
	flags.StringVar(&opts.ModelURL, "model-url", "", "OpenAI-compatible base URL, e.g. http://localhost:8000/v1")
	flags.StringVar(&opts.Model, "model", "", "Served model name")
	defaults := config.DefaultModelSettings()
	flags.DurationVar(&opts.ModelTimeout, "model-timeout", defaults.Timeout, "Deadline for each model request, e.g. 300s for CPU inference")
	flags.DurationVar(&opts.InvestigationTimeout, "investigation-timeout", defaults.InvestigationTimeout, "Total investigation deadline; must cover the model timeout")

	if command == "collect" || command == "ask" {
		defaultFormat := "md"
		if command == "ask" {
			defaultFormat = "text"
		}
		flags.StringVar(&opts.Format, "format", defaultFormat, "Output format (collect: md|json, ask: text|json)")
		flags.StringVar(&opts.Format, "o", defaultFormat, "Output format shorthand (collect: md|json, ask: text|json)")
		flags.StringVar(&opts.OutPath, "out", "", "Write output to a file path (0600 permissions) instead of stdout")
		flags.BoolVar(&opts.Quiet, "quiet", false, "Suppress progress messages on stderr")
		flags.BoolVar(&opts.Quiet, "q", false, "Suppress progress messages on stderr (shorthand)")
	}
	if command == "collect" {
		flags.StringVar(&opts.Container, "container", "", "Explicit container name for multi-container pod collection")
		flags.BoolVar(&opts.Verbose, "verbose", false, "Include captured source list and log excerpts in Markdown output")
	}
	if command == "ask" {
		flags.StringVar(&opts.Target, "target", "", "Optional target workload scope, e.g. pod/orders-web")
		flags.BoolVar(&opts.NoModel, "no-model", false, "Disable model calls even if KUBIX_MODEL_BASE_URL is configured")
	}
	if command == "mcp" {
		flags.BoolVar(&opts.AllowCurrentContext, "allow-current-context", false, "Explicitly opt in to inheriting kubeconfig current-context when --context is omitted")
	}

	flags.Usage = func() {
		printUsage(output, command)
		flags.PrintDefaults()
	}

	parseArgs := rawArgs
	if command != "" {
		parseArgs = reorderSubcommandArgs(rawArgs, flags)
	}
	if err := flags.Parse(parseArgs); err != nil {
		return opts, err
	}
	opts.Args = flags.Args()
	if command == "" && len(opts.Args) > 0 {
		return opts, errors.New("unexpected positional arguments; use --help (or subcommands: collect, ask, version)")
	}

	flags.Visit(func(f *flag.Flag) {
		if f.Name == "n" || f.Name == "namespace" {
			opts.NamespaceExplicit = true
		}
	})
	if opts.AllNamespaces && opts.NamespaceExplicit {
		return opts, errors.New("use --namespace or --all-namespaces, not both")
	}
	if opts.NamespaceExplicit && strings.TrimSpace(opts.Namespace) == "" {
		return opts, errors.New("namespace cannot be empty; use --all-namespaces to expand scope")
	}
	if opts.AllNamespaces {
		opts.Namespace = ""
	}
	if opts.ModelTimeout <= 0 || opts.InvestigationTimeout < opts.ModelTimeout {
		return opts, errors.New("model timeout must be positive and within the investigation timeout")
	}
	if command == "collect" {
		f := strings.ToLower(strings.TrimSpace(opts.Format))
		if f == "markdown" {
			f = "md"
		}
		if f != "md" && f != "json" && f != "text" {
			return opts, fmt.Errorf("invalid --format %q for collect (use md or json)", opts.Format)
		}
		opts.Format = f
		if len(opts.Args) > 2 {
			return opts, errors.New("kubix collect accepts at most one target (e.g. deploy/payments or deploy payments)")
		}
	}
	if command == "ask" {
		f := strings.ToLower(strings.TrimSpace(opts.Format))
		if f == "md" || f == "markdown" {
			f = "text"
		}
		if f != "text" && f != "json" {
			return opts, fmt.Errorf("invalid --format %q for ask (use text or json)", opts.Format)
		}
		opts.Format = f
		if strings.TrimSpace(strings.Join(opts.Args, " ")) == "" {
			return opts, errors.New("kubix ask requires a question (e.g. kubix ask \"why is checkout restarting?\")")
		}
	}
	if command == "mcp" {
		if len(opts.Args) > 0 {
			return opts, errors.New("kubix mcp takes no positional arguments")
		}
		if !opts.Demo && strings.TrimSpace(opts.Context) == "" && !opts.AllowCurrentContext {
			return opts, errors.New("kubix mcp requires an explicit --context <name> (or --demo) to prevent silent kubeconfig context switches; pass --allow-current-context to opt in to current-context")
		}
	}
	return opts, nil
}

func Run(args []string, stdout, stderr io.Writer) int {
	return RunWithIO(args, os.Stdin, stdout, stderr)
}

func RunWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var parseOut bytes.Buffer
	opts, err := Parse(args, &parseOut)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = stdout.Write(parseOut.Bytes())
		return 0
	}
	if err != nil {
		if parseOut.Len() > 0 {
			_, _ = stderr.Write(parseOut.Bytes())
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 2
	}
	if opts.Version {
		fmt.Fprintln(stdout, versionLine())
		return 0
	}
	settings, err := config.FromEnv(opts.ModelURL, opts.Model, opts.Demo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	settings.Timeout, settings.InvestigationTimeout = opts.ModelTimeout, opts.InvestigationTimeout
	var backend core.Backend
	if opts.Demo {
		backend = demo.New()
	} else {
		backend, err = kube.NewScoped(opts.Context, opts.Kubeconfig, kube.ScopeOptions{Namespace: opts.Namespace, NamespaceExplicit: opts.NamespaceExplicit, AllNamespaces: opts.AllNamespaces})
		if err != nil {
			fmt.Fprintln(stderr, "Unable to load Kubernetes credentials/context. Check kubeconfig or run kubix --demo.")
			return 2
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	switch opts.Command {
	case "collect":
		return runCollect(ctx, opts, backend, stdout, stderr)
	case "ask":
		return runAsk(ctx, opts, backend, settings, stdout, stderr)
	case "mcp":
		srv := mcp.NewServer(backend, Version, opts.Demo, opts.InvestigationTimeout)
		if err := srv.Serve(ctx, stdin, stdout, stderr); err != nil && ctx.Err() == nil {
			return 1
		}
		return 0
	}
	investigator := agent.New(backend, settings, opts.Demo)
	workspace := tui.New(ctx, backend, investigator, opts.Demo)
	if !opts.Demo {
		choices, discoveryErr := kube.ListContexts(opts.Kubeconfig)
		inCluster := opts.Kubeconfig == "" && opts.Context == "" && backend.ContextName() == "in-cluster" && (discoveryErr != nil || len(choices) == 0)
		workspace.ConfigureNamespaces(namespaceSessionOpener(opts, settings, inCluster))
		if discoveryErr == nil {
			contexts := make([]tui.ContextChoice, 0, len(choices))
			for _, choice := range choices {
				namespace := choice.Namespace
				mode := tui.ScopeContextDefault
				if opts.NamespaceExplicit {
					namespace = opts.Namespace
					mode = tui.ScopeExplicitNamespace
				}
				if opts.AllNamespaces {
					namespace = ""
					mode = tui.ScopeAllNamespaces
				}
				contexts = append(contexts, tui.ContextChoice{
					Name:      choice.Name,
					Namespace: namespace,
					Mode:      mode,
					Current:   choice.Name == backend.ContextName(),
				})
			}
			workspace.ConfigureContexts(contexts, sessionOpener(opts, settings, inCluster))
		}
	}
	defer workspace.Close()
	program := tea.NewProgram(workspace, tea.WithAltScreen(), tea.WithMouseCellMotion(), tea.WithContext(ctx))
	if _, err := program.Run(); err != nil && ctx.Err() == nil {
		fmt.Fprintln(stderr, "Could not open the terminal UI. Run kubix in an interactive terminal.")
		return 1
	}
	return 0
}

// sessionOpener constructs independent context sessions using the exact
// effective context and scope requested by the TUI; the TUI owns their lifetime.
// inCluster is true only when the session started from in-cluster config with
// no kubeconfig contexts, so a real kubeconfig context literally named
// "in-cluster" is never rewritten to current-context.
func sessionOpener(opts Options, settings config.ModelSettings, inCluster bool) tui.SessionOpener {
	return func(sessionCtx context.Context, req tui.SessionScope) (tui.Session, error) {
		if err := sessionCtx.Err(); err != nil {
			return tui.Session{}, err
		}
		targetContext := req.Context
		if inCluster && targetContext == "in-cluster" {
			targetContext = ""
		}
		var scope kube.ScopeOptions
		switch req.Mode {
		case tui.ScopeAllNamespaces:
			scope = kube.ScopeOptions{AllNamespaces: true}
		case tui.ScopeExplicitNamespace:
			scope = kube.ScopeOptions{Namespace: req.Namespace, NamespaceExplicit: true}
		default:
			scope = kube.ScopeOptions{}
		}
		selected, err := kube.NewScoped(targetContext, opts.Kubeconfig, scope)
		if err != nil {
			return tui.Session{}, err
		}
		if err := sessionCtx.Err(); err != nil {
			return tui.Session{}, err
		}
		next := agent.New(selected, settings, false)
		if err := sessionCtx.Err(); err != nil {
			next.Close()
			return tui.Session{}, err
		}
		return tui.Session{Backend: selected, Investigator: next}, nil
	}
}

// namespaceSessionOpener constructs an independent session for the active
// context with a new namespace scope without writing kubeconfig.
func namespaceSessionOpener(opts Options, settings config.ModelSettings, inCluster bool) tui.NamespaceSessionOpener {
	open := sessionOpener(opts, settings, inCluster)
	return func(sessionCtx context.Context, contextName, namespace string, allNamespaces bool) (tui.Session, error) {
		req := tui.SessionScope{
			Context:   contextName,
			Mode:      tui.ScopeExplicitNamespace,
			Namespace: namespace,
		}
		if allNamespaces {
			req = tui.SessionScope{
				Context: contextName,
				Mode:    tui.ScopeAllNamespaces,
			}
		}
		return open(sessionCtx, req)
	}
}
