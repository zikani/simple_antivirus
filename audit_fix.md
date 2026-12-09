# Simple Antivirus / Sentinel — Deep Source Audit & Remediation

**Audit scope:** Detector execution/timeout handling, scan worker pipeline, file identity and traversal, verdict flow, quarantine/recovery, update trust boundary and service IPC.  
**Audit posture:** Preserve conservative verdict semantics and existing identity/integrity safeguards. No malware samples were executed outside controlled tests.

## Source evidence reviewed

| File | Blob SHA | Lines | Reviewed areas |
|---|---|---:|---|
| `sentinel/engine/orchestrator.py` | `b46ce9eb0248add9b91715dbaea455522c6a2769` | 1197 | detector executor, registration, detector execution and timeout telemetry |
| `sentinel/engine/scanning/workers.py` | current source fetched | >320 | bounded producer/consumer and async batch worker pipeline (partial review) |
| `sentinel/engine/scanning/file_reader.py` | `be9bb5dbd6624cd413ebb3df1479f49fb168506c` | 259 | no-follow open, bounded read, pre/post file identity |
| `sentinel/engine/scanning/traversal.py` | `445773b8aeb342dddd7882aaaf4188781621e026` | 229 | symlink handling, exclusions, directory identity and traversal |
| `sentinel/engine/verdict.py` | current source fetched | — | verdict policy and evidence threshold (partial review) |
| `sentinel/engine/response/quarantine.py` | `6abb8451637e4457203f5abecc82d24f8b75d4f1` | 1179 | vault security, transactional storage and atomic metadata helper (partial review) |
| `sentinel/engine/response/recovery.py` | current source fetched | 117 | interrupted-state reconciliation |
| `sentinel/engine/intelligence/updater.py` | current source fetched | — | signed update/manifest path (partial review) |
| `sentinel/service/server.py`, `native/sentinel_service/src/protocol_validator.c` | current source fetched | — | HTTP service routes and native message validation (partial review) |

## Confirmed findings

### SA-01 — Detector timeout does not terminate the detector thread; pending work queue is unbounded
**Severity: High**  
**Locations:** `sentinel/engine/orchestrator.py:34–98, 421–515`

`_DaemonTimeoutExecutor` constructs a standard unbounded `queue.Queue` at line 34. `run()` enqueues every detector call with `put()` at lines 83–85, then waits for a timeout. When the wait expires, it raises TimeoutError but does not cancel or terminate the worker currently executing that function. The worker continues until the detector returns. `_run_detectors()` records a timeout and proceeds to later detectors at 471–502.

**Impact:** A detector that hangs permanently can occupy a worker indefinitely. Repeated timeouts can occupy all workers while additional calls continue accumulating in the unbounded queue. Later scans can suffer starvation and memory growth. A timeout is not a thread kill.

**Required fix:** Bound queue capacity and use non-blocking admission control. Track timed-out detector identities and prevent unbounded resubmission while an earlier call is still running. For third-party/untrusted detectors, use process isolation with a killable worker boundary. Ensure skipped/timed-out detector work marks inspection incomplete and can never silently contribute to a clean verdict.

**Required tests:** Hang all detector workers, submit more scans, and assert queue/memory remains bounded, scan result reports incomplete inspection, and service remains responsive. Verify detector recovery after timeout and process termination policy.

### SA-02 — Executor shutdown cannot guarantee worker termination
**Severity: Medium**  
**Location:** `sentinel/engine/orchestrator.py:100–107`

Shutdown sets `_closed`, enqueues one sentinel per worker, then clears the worker list. It does not join workers. A worker blocked forever inside a detector will never consume its sentinel. Daemon status prevents that thread from holding process exit open, but does not reclaim its resources during the process lifetime.

**Impact:** Repeated engine creation/shutdown or reload cycles can leave stuck daemon workers alive until process exit.

**Required fix:** Pair process-isolated detector execution with explicit worker lifecycle and bounded join. If threads remain supported, report stuck worker count and prevent unbounded executor recreation.

**Required tests:** Shut down with a blocked detector; assert bounded shutdown behaviour, accurate stuck-worker telemetry and no unbounded accumulation after repeated cycles.

## Verified safeguards to preserve

### SA-G1 — File scanning opens the file once and validates identity
**Locations:** `sentinel/engine/scanning/file_reader.py:37–56, 156–180`

The reader opens with `O_NOFOLLOW` where supported, verifies a regular file, hashes through the open descriptor and compares pre/post device, inode, size and mtime identity. Content is withheld if identity verification fails (165–176). Preserve this single-snapshot model; add Windows reparse-point and race tests.

### SA-G2 — Traversal explicitly skips symlinks and tracks directory identity
**Locations:** `sentinel/engine/scanning/traversal.py:47–69, 161–209`

Traversal uses scandir, does not follow symlinks, tracks directory device/inode pairs to avoid loops, and emits explicit skipped/inaccessible outcomes. Preserve explicit completeness accounting.

### SA-G3 — Quarantine vault has meaningful integrity/security controls
**Locations:** `sentinel/engine/response/quarantine.py:551–590` and atomic metadata helper around 539–548.

The service rejects symlinked vault/index paths, applies restrictive permissions, uses encryption/HMAC key material and verifies vault security during initialization. The metadata helper writes a temporary file then replaces the target. These are valuable controls; do not simplify them into plain file moves.

### SA-G4 — Native IPC validator enforces fixed-size and field constraints
**Location:** `native/sentinel_service/src/protocol_validator.c:1–`

The validator checks magic/version/type/length/flags/status, bounded IDs, file identity flags, policy version/deadline/cache limits and fixed payload sizes. Preserve these checks and extend fuzzing for malformed UTF-16, boundary lengths and integer overflow.

## Further review requirements

- Exercise every quarantine state transition with crash injection: before payload commit, after payload commit, during DB update, during restore copy and after destination verification. Recovery code must never mark unverified bytes as restored.
- Review all verdict branches against incomplete scan, timeout, archive extraction failure, cancellation and detector error. Incomplete inspection must remain distinct from clean.
- Service endpoints should enforce request-body size limits, authentication on every non-health route, strict schema validation and bounded job submission. The native protocol's message limits do not automatically protect the Python HTTP surface.
- Signed definition updates should be tested for key rotation, rollback, malformed manifests, duplicate names, path traversal, archive bombs and interrupted activation.

## Priority

1. P0: SA-01 bounded detector admission and killable isolation.
2. P1: SA-02 worker lifecycle/telemetry.
3. P1: end-to-end quarantine/recovery failure injection.
4. P1: incomplete-scan verdict matrix.
5. P2: service/native IPC fuzzing and updater adversarial tests.

## Audit limitations

The detector, file identity and native validation paths have direct line evidence. Quarantine, updater, service and verdict modules received focused rather than exhaustive line-range review. This document is not a certification that Sentinel is malware-proof or that its Windows kernel driver/service is safe for production deployment.
