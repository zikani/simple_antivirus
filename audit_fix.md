# Simple Antivirus / Sentinel — Audit Fix Plan

**Audit baseline:** `main` at `238c51a1799a5e4e0cf9e90e5602cdc1ef943c5c` (8 Dec 2026)  
**Document status:** Security-engineering remediation plan.  
**Scope:** Detector execution isolation, verdict integrity, file identity, quarantine/recovery, definition updates and service boundaries.

## Executive summary

Sentinel's latest CI run 78 passed. The architecture includes meaningful security controls: structured verdicts, file identity checks, quarantine integrity, signed update metadata and service request validation.

The highest-priority finding is detector execution resource exhaustion. A timeout does not terminate a Python thread, and the inspected daemon executor uses a fixed worker count with an unbounded task queue. A sufficiently large number of hung detectors can occupy all workers while additional tasks accumulate.

## Findings and remediation

### SA-01 — Detector timeouts do not stop hung worker functions

**Severity:** High  
**Primary file:** `sentinel/engine/orchestrator.py` — `_DaemonTimeoutExecutor`  
**Evidence:** Detector work is submitted to a fixed set of daemon workers backed by an unbounded `queue.Queue`. A caller timeout does not terminate the running worker function.

**Risk:** Repeated permanently hung detector calls can consume every worker. New work continues to queue, allowing resource growth and scan starvation.

**Fix**
1. Replace the unbounded queue with a bounded queue and explicit admission control.
2. Define a maximum pending detector workload.
3. Add per-detector timeout/circuit-breaker state and avoid repeatedly scheduling a detector that is already stuck.
4. Expose worker saturation and rejected-work metrics.
5. For untrusted or potentially unstable detector implementations, use process isolation with enforceable termination.
6. Ensure a timed-out or skipped detector makes the scan incomplete/unknown; never convert it into a clean verdict.
7. Add a bounded shutdown procedure for workers and child processes.

**Acceptance tests**
- Submit more permanently blocked tasks than worker capacity.
- Assert pending queue size remains bounded.
- Assert new work is rejected or deferred with an explicit incomplete result.
- Verify no timeout path returns a clean verdict.
- Verify healthy detectors continue after a faulty detector is quarantined/disabled.
- Verify shutdown does not hang indefinitely.

### SA-02 — Preserve conservative verdict semantics

**Severity:** High (regression guard)  
**Primary files:** `sentinel/engine/verdict.py`, `sentinel/engine/orchestrator.py`  
**Evidence:** The inspected verdict model distinguishes evidence strengths, deduplicates correlated evidence and restricts automatic quarantine to malicious verdicts. The orchestrator tracks detector errors and incomplete inspection.

**Fix**
1. Treat unreadable files, detector timeouts, parser failures and cancelled scans as incomplete/unknown.
2. Do not cache incomplete results as clean.
3. Keep weak heuristic evidence from independently authorising destructive response.
4. Require strong, explainable evidence for automatic quarantine.
5. Record the detector identity, version and evidence provenance for every verdict.

**Acceptance tests**
- Detector timeout plus no positive evidence is not clean.
- Weak evidence alone does not auto-quarantine.
- Correlated duplicate evidence does not inflate confidence.
- Cancelled and partially scanned directories remain incomplete.
- Cache cannot turn a prior incomplete result into clean.

### SA-03 — Maintain file identity protections through the full scan lifecycle

**Severity:** High  
**Primary files:** `sentinel/engine/scanning/file_reader.py`, `sentinel/engine/scanning/traversal.py`, file identity helpers  
**Evidence:** The inspected reader/traversal code uses file descriptors, no-follow protections where available, pre/post identity checks and directory identity tracking.

**Fix**
1. Preserve descriptor-based reads and identity checks during refactors.
2. Revalidate identity immediately before response actions such as quarantine.
3. Ensure quarantine operates on the object that was scanned, not merely the same pathname.
4. Handle platform-specific reparse points, hard links and file replacement explicitly.
5. Log identity mismatch as a scan/response failure, not a clean result.

**Acceptance tests**
- Replace a file between discovery, scanning and quarantine.
- Swap symlink/reparse-point targets.
- Modify file size or identity while scanning.
- Verify response never quarantines an unrelated replacement file.

### SA-04 — Quarantine and recovery require end-to-end fault injection

**Severity:** High  
**Primary files:** `sentinel/engine/response/quarantine.py`, recovery modules and integrity tests  
**Evidence:** The inspected implementation includes encrypted payloads, metadata integrity checks and recovery validation. These controls need end-to-end failure testing across interruption boundaries.

**Fix**
1. Test every stage: source capture, encryption, metadata write, atomic commit, source removal, restore and cleanup.
2. Ensure the original file is not removed until the quarantined payload and metadata are durably committed.
3. Use atomic file replacement and restrictive permissions where supported.
4. Prevent path traversal and destination overwrite during restore.
5. Verify integrity before restoring any bytes.
6. Preserve recoverable state if a crash occurs between commit stages.

**Acceptance tests**
- Inject process termination/failure at every transition.
- Tamper with payload and metadata.
- Restore to an existing destination and verify safe refusal/explicit overwrite policy.
- Test permission failures and disk-full conditions.
- Confirm failed quarantine never reports success or silently deletes the original.

### SA-05 — Signed definition updates need adversarial validation

**Severity:** High  
**Primary files:** `sentinel/engine/intelligence/updater.py`, update validator and manifest code  
**Evidence:** The inspected update path includes signed metadata, hash verification and anti-rollback controls.

**Fix**
1. Keep signature verification before installation.
2. Bind each artifact hash, version, platform and channel to the signed manifest.
3. Reject expired, malformed, unsupported or rollback manifests.
4. Stage updates separately and atomically activate only after validation.
5. Preserve the previous known-good definitions if activation fails.
6. Enforce download size and timeout limits.

**Acceptance tests**
- Invalid signature, altered artifact, rollback version and wrong-platform package are rejected.
- Interrupted download does not replace active definitions.
- Failed activation restores previous known-good definitions.
- Redirect and TLS policy are tested.

### SA-06 — Native service and IPC boundaries require protocol fuzzing

**Severity:** Medium  
**Primary files:** `sentinel/service/server.py`, `sentinel/service/job_manager.py`, `native/sentinel_service/src/protocol_validator.c`, `native/sentinel_service/src/service_core.c`

**Fix**
1. Validate message length, type, schema and allowed operation before dispatch.
2. Enforce authentication/authorisation at the service boundary.
3. Bound request queues, concurrent jobs and per-client resource use.
4. Reject duplicate, malformed and out-of-order protocol messages safely.
5. Avoid trusting client-supplied filesystem paths or privileged operation parameters.

**Acceptance tests**
- Fuzz malformed lengths, truncated messages, invalid enum values and oversized payloads.
- Test unauthorised requests and replayed requests.
- Assert service remains responsive after invalid input.
- Run native sanitizers where supported.

## Implementation order

1. **P0:** SA-01 bounded detector execution and isolation.
2. **P1:** SA-02 conservative verdict regression suite.
3. **P1:** SA-04 quarantine/recovery fault injection.
4. **P1:** SA-05 update integrity and rollback tests.
5. **P2:** SA-03 file identity regression tests.
6. **P2:** SA-06 IPC fuzzing and resource limits.

## Security release gate

- [ ] Hung detectors cannot exhaust unbounded resources.
- [ ] Incomplete scans never become clean.
- [ ] File identity is revalidated before destructive response.
- [ ] Quarantine is crash-safe and recovery verifies integrity.
- [ ] Definition updates require valid signed metadata.
- [ ] Service IPC rejects malformed and unauthorised operations.
- [ ] Native driver/service claims match what is actually built, signed and runtime-tested.

**Audit limitation:** CI passing does not prove antivirus effectiveness or driver readiness. This plan is based on source inspection and existing tests; no malware corpus, kernel driver or hostile production environment was exercised during this audit.
