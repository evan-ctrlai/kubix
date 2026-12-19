**Kubix Incident Bundle** · `pods/billing-5f8d9-k9m2p in payments` · ctx `restricted-prod` · `2026-12-17T12:00:08Z` · `0 redacted`
**Top findings:** CrashLoopBackOff (Ready 0/1 | restarts 5 | node worker-restricted-02 | last exit OOMKilled)
`pod-golden-rbac-403-degraded` · 7 sources · 18 citations

**CrashLoop investigation · billing-5f8d9-k9m2p**

**Captured observations**
- At capture, pod `billing-5f8d9-k9m2p` was **CrashLoopBackOff**. [E8]
- Container `billing` has 5 restarts [E12]; last termination: OOMKilled [E16] (exit 137) [E17]; memory limit: 256Mi [E18].

**Gaps and limits**
- ReplicaSet owner (unavailable): Kubernetes denied this read (403); check read-only RBAC for the resource. [E2]
- Pod events (unavailable): Kubernetes denied this read (403); check read-only RBAC for the resource. [E3]
- Assigned Node · worker-restricted-02 (unavailable): Kubernetes denied this read (403); check read-only RBAC for the resource. [E4]
- Previous logs · billing (unavailable): Kubernetes denied this read (403); check read-only RBAC for the resource. [E6]
- Current logs · billing (unavailable): Kubernetes denied this read (403); check read-only RBAC for the resource. [E7]
- Collection is sequential, not an atomic cluster snapshot; capture times and resource versions describe each read
- Only current sanitized workload state, a bounded event page, and sampled logs are collected; no deployment history or metrics are available
- ReplicaSet owner: Kubernetes denied this read (403); check read-only RBAC for the resource.
- Deployment traversal was skipped because the ReplicaSet owner could not be read
- Pod events: Kubernetes denied this read (403); check read-only RBAC for the resource.
- Assigned Node · worker-restricted-02: Kubernetes denied this read (403); check read-only RBAC for the resource.
- Previous logs · billing: Kubernetes denied this read (403); check read-only RBAC for the resource.
- Current logs · billing: Kubernetes denied this read (403); check read-only RBAC for the resource.

An unavailable previous-log sample leaves earlier container output unknown; missing logs do not prove no failure occurred.

**Next checks**
- Compare the cited states, events, and errors with the intended workload configuration. Configuration and Secret values were not inspected.
- Resolve unavailable reads or sampling gaps before deciding on a cause.

This capture does not establish a root cause. No changes were executed.

---
*Redactions: 0 (0 secret(s) scrubbed, 0 sensitive key(s) redacted) · Sanitization: 0 (0 terminal control(s) stripped, 0 truncation(s)). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*
