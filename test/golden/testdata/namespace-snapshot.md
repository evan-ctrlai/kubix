**Kubix Incident Bundle** · `namespace/payments` · ctx `prod-us` · `2026-12-17T12:00:05Z` · `0 redacted`
**Top findings:** 1 unhealthy Pod(s) · 1 degraded Deployment(s) · Services truncated (20/21 retained)
`namespace-golden-payments` · 4 sources · 16 citations

**Namespace incident snapshot · payments**

**Captured observations**
- Namespace Pods sample found **1** unhealthy/restarting Pod(s). [E5]
- Namespace Deployments sample found **1** degraded/progressing Deployment(s). [E9]
- Namespace Services sample retained **20** [E14] of **21** [E13] fetched Service(s) (1 omitted by cap [E15]; truncated).
- A related event reports: BackOff: Back-off restarting container checkout. [E16]

**Gaps and limits**
- Namespace Services sample was truncated: retained 20 of 21 fetched (1 omitted by the 20-Service cap)
- Logs and events are bounded samples; capture times, queries and exact limits are available in the evidence viewer.
- Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read
- Namespace snapshot examines bounded pages (up to 100 Pods/Deployments, 50 Services, and 50 Warning Events), prioritizing unhealthy workloads and newest events before capping

**Next checks**
- Compare the cited states, events, and errors with the intended workload configuration. Configuration and Secret values were not inspected.
- Resolve unavailable reads or sampling gaps before deciding on a cause.

This capture does not establish a root cause. No changes were executed.

---
*Redactions: 0 (0 secret(s) scrubbed, 0 sensitive key(s) redacted) · Sanitization: 0 (0 terminal control(s) stripped, 0 truncation(s)). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*
