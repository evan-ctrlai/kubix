---
trigger: glob
description: "Kubix security, trust-boundary, and zero-alloc redaction invariants."
globs: "internal/redact/**, internal/mcp/**, internal/kube/**, internal/bundle/**"
---

# Kubix Security and Performance Invariants

These invariants guard the read-only Kubernetes investigation engine across the
TUI, headless CLI (`kubix collect` / `kubix ask`), and stdio MCP server (`kubix mcp`).

## 1. Read-Only Kubernetes Boundary & Projections (`internal/kube`)

- Never add Kubernetes mutations, exec, port-forward, shell, kubeconfig writes,
  or `Secret` object reads. Only `ImagePullSecrets` names (`ref.Name`) may be projected.
- Never project `Command`, `Args`, `Env`, `EnvFrom`, `Ingress`, or arbitrary
  `Annotations` (especially `kubectl.kubernetes.io/last-applied-configuration`).
  The only whitelisted annotation read is `deployment.kubernetes.io/revision` on `ReplicaSet`.
- Keep workload health and rollout-completion checks unified through
  `workloadRolloutComplete` / `deploymentStatus` across `Deployment`, `StatefulSet`,
  and `DaemonSet`: never skip a rollout as healthy unless `ObservedGeneration >= Generation`,
  updated/ready/available replicas meet desired replicas, `UnavailableReplicas == 0`,
  and neither `Progressing=False|Unknown` nor `Available=False` is set.
- Keep `captureSession.resource` serialized payload copies immutable (convert
  local `[]byte` once via `string(encoded)` and do not retain mutable aliases).

## 2. Redaction, Escape Stripping & UTF-8 Bounding (`internal/redact`, `internal/bundle`)

- `redact.TextWithStats` must remain idempotent in output (`Redact(Redact(s)) == Redact(s)`),
  leave zero ESC (`0x1b`), C0 (except `\n`, `\t`), DEL (`0x7f`), or C1 (`U+0080..U+009F`)
  controls behind, and avoid double-counting already-redacted `[REDACTED]` placeholders.
- Keep `BenchmarkRedactTextPlain` at `0 B/op, 0 allocs/op` (~210 ns/op) with
  `scanTextFlags` fast-path guards staying strictly equivalent to the underlying
  RE2 `(?i)` rules (including U+017F `ſ` and U+212A `K` simple case folds).
- Strip CSI, ST/BEL-terminated non-greedy OSC (`[^\x07\x1b]*`), charset/nF, and
  standard 2-byte ESC controls before secret boundary regexes run so leftover
  escape bytes are never glued onto tokens.
- In `ValueWithStats` / `walkDirect` / `walk`, check `isSensitiveKey(k) || isSensitiveKey(rk)`
  after sanitizing map keys, and never allow a colliding key to overwrite a `[REDACTED]` entry.
- In `bundle.Prose`, run `redact.Text` before `proseReplacer` (and re-redact after
  single-pass `html.UnescapeString`) so neutralizing `&` and `[` never breaks
  signed-URL redaction or ANSI CSI stripping while still preventing `[E#]` forgery.
- Always bound arbitrary byte/string payloads with `redact.TruncateUTF8Bytes` /
  `redact.TruncateUTF8String`: reserve suffix bytes within `maxBytes`, trim only
  an incomplete trailing rune (≤ 3 bytes), and normalize malformed UTF-8 in a
  single linear pass instead of an $O(N^2)$ `for !utf8.Valid(...)` loop.

## 3. MCP Trust Boundary & Memory Safety (`internal/mcp`, `internal/cli`)

- `kubix mcp` must fail closed when neither `--context`, `--demo`, nor
  `--allow-current-context` is passed; JSON-RPC notifications must emit zero bytes
  on stdout; string and integer JSON-RPC `id`s must round-trip cleanly.
- When `-n` is pinned, `resolveNamespace` must reject any out-of-scope namespace
  argument with `isError: true` across **all** resource kinds, including `nodes`.
- Keep `tools/list` catalog immutable (`bytes.Clone(cachedToolsListJSON)`).
- Only call `storeInvestigationOwned` with an investigation already isolated by
  `bundle.Build` (`inv.Clone()`), and never mutate stored `*core.Investigation`
  instances during `RenderMarkdown`, `json.Marshal`, or `toolReadCitation`.
- Enforce the 16 KiB UTF-8 byte cap on all `kubix_read_citation` paths (pointer,
  line-range, and fallback) and the strict 64 KiB encoded UTF-8 byte budget
  (`65,536` bytes, including JSON escaping and indentation) **before** final
  serialization in `toolJSON` and `compactBundleResponse`. Never slice serialized
  JSON or append prose after it: return valid JSON envelopes (reducing lists by
  whole items, returning a compact bundle envelope with `truncated: true`,
  `coverage`, and bounded `citation_ids` while keeping the full sanitized capture
  in the session cache, or returning a bounded explicit `toolError` when a useful
  response cannot fit). Retain `truncateMCPResponse` unit and fuzz coverage for
  UTF-8 text bounding and malformed bytes.

## 4. Bundle Parsing & Schema Seam (`internal/bundle`, `internal/core`)

- Parse JSON observations into a slice parallel to `inv.Observations` (never a
  `map[string]any` keyed by `o.ID`) so duplicate/empty IDs cannot cross-contaminate
  observations and non-`unavailable`/`changed` states remain consistent.
- Guard `AddJSONCitations` and `AddJSONCitationsParsed` against `nil` receivers.
- Mark `kubix.bundle/v1` top-level bundles with `untrusted_cluster_data: true`
  and preserve backwards compatibility of `Observation` payloads within v1.

## 5. Required Verification Before Merge / Release

```sh
go mod verify
go vet ./...
go test ./...
go test -fuzz=FuzzRedactTextWithStats -fuzztime=15s ./internal/redact/...
go test -fuzz=FuzzTruncateMCPResponse -fuzztime=15s ./internal/mcp/...
go test -bench=. -benchmem ./internal/redact/...
go build ./cmd/kubix
```

Linux CI additionally verifies `go test -race ./...` across all packages.
