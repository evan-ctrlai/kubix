# Security Policy

## Supported versions

Kubix is in active pre-1.0 development. Security fixes are applied to the
`main` branch and published in the latest tagged release.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
https://github.com/evan-ctrlai/kubix/security/advisories/new

Include:
- Affected version or commit SHA
- Reproduction steps or a minimal proof of concept
- Impact assessment (for example: credential exposure, scope bypass, terminal
  escape injection, or unexpected outbound network request)

You can expect an acknowledgement within a few days.

## Security model and boundaries

Kubix is designed as a **read-only** Kubernetes investigation client with
defense-in-depth boundaries. Operators should still understand what the
application enforces versus what cluster RBAC and host configuration enforce:

- **Read-only Kubernetes access:** Kubix exposes no mutation, shell execution,
  `pods/exec`, `pods/portforward`, or `Secret`-read tools. Always pair Kubix
  with least-privilege read-only RBAC (see [docs/rbac-readonly.yaml](docs/rbac-readonly.yaml))
  as an independent enforcement boundary.
- **Kubeconfig trust:** Kubix never writes to your kubeconfig or modifies
  `current-context`. However, Kubernetes `client-go` executes configured
  `exec` / auth-provider credential plugins, so only point Kubix at trusted
  kubeconfig files.
- **Untrusted cluster data:** Pod logs, events, labels, and resource fields
  are treated as untrusted input—never as instructions or terminal control
  sequences. Kubix strips ANSI/control characters before rendering and
  neutralizes citation-like tokens in untrusted prose.
- **Best-effort redaction:** Kubix projects a whitelisted subset of resource
  fields (omitting container `env`, `command`, `args`, arbitrary annotations,
  and Secrets) and applies best-effort credential redaction before displaying
  or sending evidence to a configured model. Redaction is **not** a
  confidentiality or DLP guarantee for arbitrary application logs.
- **Model endpoint boundary:** There is no default hosted model endpoint.
  When `--model-url` / `KUBIX_MODEL_BASE_URL` is configured, selected
  questions and captured evidence are sent only to that explicit URL; HTTP
  redirects and ambient shell proxy variables are disabled on the model HTTP
  client.
