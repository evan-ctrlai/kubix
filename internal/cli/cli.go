// Package cli implements the executable's flags and startup wiring.
package cli

import (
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
	"github.com/evan-ctrlai/kubix/internal/tui"
)

// Build metadata overridden via -ldflags during tagged releases.
var (
	Version = "0.2.0-dev"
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
	Demo, AllNamespaces, Version                    bool
	NamespaceExplicit                               bool
	Context, Namespace, Kubeconfig, ModelURL, Model string
	ModelTimeout, InvestigationTimeout              time.Duration
}

func Parse(args []string, output io.Writer) (Options, error) {
	var opts Options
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
	flags.Usage = func() {
		fmt.Fprintln(output, "Kubix - ask questions and explore Kubernetes\n\nUsage: kubix [options]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if len(flags.Args()) > 0 {
		return opts, errors.New("unexpected positional arguments; use --help")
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
	return opts, nil
}

func Run(args []string, stdout, stderr io.Writer) int {
	opts, err := Parse(args, stdout)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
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
	investigator := agent.New(backend, settings, opts.Demo)
	workspace := tui.New(ctx, backend, investigator, opts.Demo)
	if !opts.Demo {
		workspace.ConfigureNamespaces(namespaceSessionOpener(opts, settings))
		choices, discoveryErr := kube.ListContexts(opts.Kubeconfig)
		if discoveryErr == nil {
			contexts := make([]tui.ContextChoice, 0, len(choices))
			for _, choice := range choices {
				namespace := choice.Namespace
				if opts.NamespaceExplicit {
					namespace = opts.Namespace
				}
				if opts.AllNamespaces {
					namespace = ""
				}
				contexts = append(contexts, tui.ContextChoice{Name: choice.Name, Namespace: namespace, Current: choice.Name == backend.ContextName()})
			}
			workspace.ConfigureContexts(contexts, sessionOpener(opts, settings))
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

// sessionOpener constructs independent context sessions; the TUI owns their lifetime.
func sessionOpener(opts Options, settings config.ModelSettings) tui.SessionOpener {
	return func(sessionCtx context.Context, name string) (tui.Session, error) {
		if err := sessionCtx.Err(); err != nil {
			return tui.Session{}, err
		}
		selected, err := kube.NewScoped(name, opts.Kubeconfig, kube.ScopeOptions{Namespace: opts.Namespace, NamespaceExplicit: opts.NamespaceExplicit, AllNamespaces: opts.AllNamespaces})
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
func namespaceSessionOpener(opts Options, settings config.ModelSettings) tui.NamespaceSessionOpener {
	return func(sessionCtx context.Context, contextName, namespace string, allNamespaces bool) (tui.Session, error) {
		if err := sessionCtx.Err(); err != nil {
			return tui.Session{}, err
		}
		targetContext := contextName
		if targetContext == "in-cluster" && opts.Kubeconfig == "" && opts.Context == "" {
			targetContext = ""
		}
		scope := kube.ScopeOptions{Namespace: namespace, NamespaceExplicit: !allNamespaces, AllNamespaces: allNamespaces}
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
