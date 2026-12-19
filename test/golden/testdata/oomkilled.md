**Kubix Incident Bundle** · `pods/nightly-rollup-9f4c2 in batch` · ctx `prod-us` · `2026-12-17T12:00:09Z` · `0 redacted`
**Top findings:** OOMKilled (Ready 0/1 | restarts 3 | node node-mem-01 | last exit OOMKilled)
`pod-golden-oomkilled` · 8 sources · 40 citations

**CrashLoop investigation · nightly-rollup-9f4c2**

**Captured observations**
- At capture, pod `nightly-rollup-9f4c2` was **OOMKilled**. [E9]
- Container `worker` has 3 restarts [E13]; current termination: OOMKilled [E15] (exit 137) [E16]; memory limit: 128Mi [E19].
- Node `node-mem-01` was **Ready** (CPU 4 | memory 16Gi). [E30] [E31]
- Node condition `MemoryPressure=True` (KubeletHasInsufficientMemory). [E37]
- Previous logs · worker report: `2026-12-17T11:56:59Z FATAL: memory allocation failed near 128Mi limit`. [E39]
- Current logs · worker report: `2026-12-17T11:57:00Z INFO loading partition 2026-12-17`. [E40]
- Captured owning Job `nightly-rollup-20261217`: Succeeded 0/1 | active 0 | failed 3. [E21]
- Captured owning CronJob `nightly-rollup`: Schedule 0 2 * * * | active 0. [E27]

**Gaps and limits**
- Logs and events are bounded samples; capture times, queries and exact limits are available in the evidence viewer.
- Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read
- Only current sanitized workload state, a bounded event page, and sampled logs are collected; no deployment history or metrics are available

**Next checks**
- Compare the cited states, events, and errors with the intended workload configuration. Configuration and Secret values were not inspected.
- Resolve unavailable reads or sampling gaps before deciding on a cause.

This capture does not establish a root cause. No changes were executed.

---
*Redactions: 0 (0 secret(s) scrubbed, 0 sensitive key(s) redacted) · Sanitization: 0 (0 terminal control(s) stripped, 0 truncation(s)). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*
