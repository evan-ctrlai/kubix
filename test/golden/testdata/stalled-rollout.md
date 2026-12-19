**Kubix Incident Bundle** · `deployments/payments-api in payments` · ctx `prod-us` · `2026-12-17T12:00:08Z` · `0 redacted`
**Top findings:** Progressing (Ready 2/2 | updated 1) · 1 unhealthy/restarting child Pod(s)
`deployment-golden-stalled-rollout` · 7 sources · 23 citations

**Deployment investigation · payments-api**

**Captured observations**
- At capture, Deployment `payments-api` was **Progressing** (Ready 2/2 | updated 1). [E8] [E9]
- Sampled child Pod `payments-api-rev4-surge1` was **ImagePullBackOff** (Ready 0/1 | restarts 0 | node worker-02). [E21] [E22] (1 unhealthy/restarting sampled child Pod(s) [E20])
- A related event reports: ScalingReplicaSet: Scaled up replica set payments-api-rev4 to 1. [E18]
- A related event reports: SuccessfulCreate: Created pod: payments-api-rev4-surge1. [E19]
- A related event reports: Failed: Failed to pull image "registry.example.internal/payments:v4.2.0": manifest unknown. [E23]

**Gaps and limits**
- Logs and events are bounded samples; capture times, queries and exact limits are available in the evidence viewer.
- Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read
- Only current sanitized workload state and bounded ReplicaSet, Pod, and Event pages are collected

**Next checks**
- Compare the cited states, events, and errors with the intended workload configuration. Configuration and Secret values were not inspected.
- Resolve unavailable reads or sampling gaps before deciding on a cause.

This capture does not establish a root cause. No changes were executed.

---
*Redactions: 0 (0 secret(s) scrubbed, 0 sensitive key(s) redacted) · Sanitization: 0 (0 terminal control(s) stripped, 0 truncation(s)). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*
