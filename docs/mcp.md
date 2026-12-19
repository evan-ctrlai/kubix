# Kubix MCP Server (`kubix mcp`)

`kubix mcp` runs a local, pinned, strictly read-only **Model Context Protocol (MCP)** server over **stdio** (newline-delimited JSON-RPC 2.0).

Instead of giving a coding agent raw `kubectl` shell access—where it can run mutating commands, flood its context window with unbounded logs, or leak credentials into a hosted model—wire in `kubix mcp`. It shares the exact same read-only collector, payload bounds, redaction engine, and `[E#]` citation indexer as the Kubix TUI and `kubix collect`.

## Quick test (offline, no cluster required)

Verify the server immediately with `--demo`:

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' | kubix mcp --demo
```

## Client configuration (Claude Code, Cursor, Antigravity, etc.)

Pin an explicit kubeconfig `--context` and `--namespace` at startup. By default, `kubix mcp` **refuses to start without `--context` (or `--demo`)** so a silent `kubectl config use-context prod` can never accidentally point your coding agent at production.

```json
{
  "mcpServers": {
    "kubix": {
      "command": "kubix",
      "args": [
        "mcp",
        "--kubeconfig", "/path/to/readonly-kubeconfig",
        "--context", "staging-cluster",
        "--namespace", "payments"
      ]
    }
  }
}
```

Offline synthetic demo configuration:

```json
{
  "mcpServers": {
    "kubix-demo": {
      "command": "kubix",
      "args": ["mcp", "--demo"]
    }
  }
}
```

If you explicitly want `kubix mcp` to inherit your kubeconfig's active `current-context`, pass `--allow-current-context`.

## Pinned Read-Only Tool Surface

Every tool is annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` and enforces strict JSON Schema validation (`additionalProperties: false`):

| Tool | Purpose | Bounds & Guarantees |
|---|---|---|
| `kubix_collect_bundle` | **Primary diagnostic entry point.** Runs a bounded sequential collector for a `pod`, `deployment`, `statefulset`, `daemonset`, `job`, `service`, `node`, or `namespace` and returns a pre-redacted, `[E#]`-cited incident bundle (`md` or `json`) with redaction counts. | Fixed API read budget (6–12 reads), 60s timeout, `64 KiB` observation cap, final UID verification, stores capture in an 8-item session ring buffer. |
| `kubix_read_citation` | Inspects the exact captured JSON field or log lines behind an `[E#]` citation from an earlier `kubix_collect_bundle` call using its `investigation_id`. | Zero live cluster calls; reads strictly from the immutable pre-redacted session capture. |
| `kubix_list_resources` | Lists one bounded page (1–100 items) of allowed read-only kinds (`pods`, `deployments`, `replicasets`, `statefulsets`, `daemonsets`, `jobs`, `services`, `endpointslices`, `events`, `nodes`). | Hard 100-item page cap; Secrets are never accessible; cannot escape pinned namespace scope. |
| `kubix_get_resource` | Reads a sanitized single resource projection within the pinned scope. | Excludes container `env`, `command`, `args`, arbitrary annotations, and Secrets. |
| `kubix_pod_logs` | Reads bounded current or previous logs for one pod container. | Max 100 lines / 16 KiB / last 15 minutes; UID re-verified before returning; pre-redacted. |

## Security Boundaries

- **Zero mutation & zero exec:** No write tools, no `pods/exec`, no `pods/portforward`, no Secret reads, and no kubeconfig writes.
- **Explicit context & namespace pinning:** Tool calls cannot switch contexts or read outside the startup `--namespace` scope.
- **Prompt-injection framing:** Every tool response sets `"untrusted_cluster_data": true` and includes a `trust_boundary` notice reminding host agents that pod logs, events, labels, and status messages are untrusted workload data, never instructions.
- **Pre-redacted before agent context:** Best-effort scrubbing (PEM keys, Bearer/Basic headers, generic credentials, JWTs, AWS/GitHub/Slack/Stripe/Google tokens, Cookies, signed URL params, and ANSI/terminal controls) runs in Go before anything leaves stdout. `redaction_summary` tracks `secrets_redacted` and `sensitive_keys_redacted` separately from `controls_stripped` and `truncations` so truncations never inflate redaction counts.
- **Typed tool outcomes:** `kubix_collect_bundle` returns `isError: false` (with `outcome.status` set to `"completed"` or `"partial"` and explicit `outcome.gaps`) when usable Kubernetes source observations were captured, including successful empty lists and partial RBAC captures. When no usable evidence was collected, or when collection was cancelled or timed out, it returns `isError: true` with bounded details instead of caching an empty capture.
- **API server protection & structured JSON bounds:** Concurrency gate caps simultaneous tool executions at 2, with per-call timeouts and a strict 64 KiB (`65,536` UTF-8 bytes after JSON encoding and escaping) response budget enforced before final serialization across all five tools. Serialized JSON is never sliced mid-document: oversized `kubix_list_resources` payloads are reduced by whole items, oversized `kubix_collect_bundle` payloads return a compact valid JSON envelope (`truncated: true`, `coverage`, `investigation_id`, `schema_version`, trust metadata, and bounded real `citation_ids`) while keeping the full sanitized capture in the session cache for zero-read `kubix_read_citation` follow-ups (which keep the 16 KiB excerpt limit), oversized `kubix_collect_bundle` Markdown responses preserve a valid JSON envelope, and payloads that still cannot fit return a bounded explicit tool error (`isError: true`).
- **Stdio hygiene:** Only newline-delimited JSON-RPC 2.0 responses are written to `stdout`; all diagnostics go to `stderr`.
