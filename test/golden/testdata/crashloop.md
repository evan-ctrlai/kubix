**Kubix Incident Bundle** · `pods/checkout-7d9b6-x2k9p in payments` · ctx `prod-us` · `2026-12-17T12:00:08Z` · `0 redacted`
**Top findings:** CrashLoopBackOff (Ready 0/1 | restarts 12 | node worker-01)
`pod-golden-crashloop` · 7 sources · 38 citations

**CrashLoop investigation · checkout-7d9b6-x2k9p**

**Captured observations**
- At capture, pod `checkout-7d9b6-x2k9p` was **CrashLoopBackOff**. [E8]
- Container `checkout` has 12 restarts [E19]; last termination: Error [E23] (exit 1) [E24].
- Previous logs · checkout report: `2026-12-17T11:57:59Z FATAL: required setting DATABASE_URL is missing`. [E36]
- Previous logs · checkout report: `2026-12-17T11:57:59Z application exiting with code 1`. [E37]
- Captured owning ReplicaSet `checkout-7d9b6`: Ready 0/1. [E26]
- Captured owning Deployment `checkout`: Ready 0/1 | updated 1. [E31]
- A related event reports: BackOff: Back-off restarting failed container checkout in pod checkout-7d9b6-x2k9p_payments. [E35]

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
