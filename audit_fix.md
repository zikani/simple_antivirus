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


## Update — current-main commit review (9 Dec 2026)

**New source/data commit reviewed:** `7514f3eaa2be587832d7a4fe9076a3ed6f6b0d28` — `chore: update signature database to v1.3.4 and documentation`. The engine source blobs central to SA-01 and the file-identity safeguards remain unchanged; the commit primarily changes the definition database, documentation, build/update scripts and tests.

### New finding SA-03 — shipped definitions database does not match the v1.3.4 claims or its own regression test
**Severity: High — release-integrity / detection-coverage gate**  
**Locations:** `data/signatures.json` (current blob `90b3a4ff0fb76fe795c13215a2ef1e561bd25fa6`); `README.md:9,18,26,183`; `tests/intelligence/test_false_positive_regression.py:86–87`.

The current checked-in JSON parses as version `1.3.3`, contains **19,069** `verified_definitions`, **515** YARA rules, and no `contextual_indicators` array. It does contain a `behavioral_signatures` object, but that object has only three heuristic lists (`suspicious_process_names`, `suspicious_registry_keys`, and `suspicious_network_ports`) rather than the 433 contextual indicators claimed in the README. The updated README claims a v1.3.4 database with 59,841 verified hashes and 433 contextual indicators. The updated regression test requires `version == "1.3.4"` and at least 57,207 verified definitions. Therefore the current artifact cannot satisfy the test: the version assertion fails first, and the hash-count assertion would also fail if reached. The 515 YARA rules do meet the test's minimum of 483, but that does not make the database v1.3.4.

**Impact:** Documentation and release claims overstate the threat-intelligence package actually shipped in the repository. CI should fail at the exact database-version assertion, and users may believe they have a larger definition baseline than the checked-in artifact provides. Do not treat the claimed 59,841 hashes / 433 indicators as verified until the artifact itself contains and validates them.

**Required fix:** Regenerate and commit the intended v1.3.4 `data/signatures.json` artifact, or revert the README/docs/tests to the actual v1.3.3 counts. Add a single manifest/inventory validation step that checks the version, hash count, YARA count, contextual-indicator count, schema, duplicate entries, SHA-256 formatting and provenance fields against the actual JSON. Generate documentation counts from the parsed artifact rather than hard-coding them in multiple files.

**Required tests:** Parse the committed JSON in CI and assert the exact intended version and minimum inventory counts; verify every SHA-256 is 64 lowercase hex characters, entries are unique, every definition has provenance/review metadata, all YARA rules compile and carry required provenance, and all contextual indicators pass schema validation. The current `test_all_shipped_yara_rules_have_verified_provenance_and_compile` should fail against the current file at line 86; no test execution is claimed here.

### Commit-level disposition

- The signature-data/documentation update does **not** fix SA-01 (unbounded detector admission / non-terminating timed-out threads) or SA-02 (shutdown without joining workers).
- Preserve SA-G1 through SA-G4; the definition update is not evidence that file identity, traversal, quarantine integrity or native IPC validation changed.
- Current `sentinel/engine/orchestrator.py` remains blob `b46ce9eb0248add9b91715dbaea455522c6a2769` (1,197 lines); current scanning worker pipeline is blob `876b901440d250c8785409ffe3ec2824e0787bf8` (253 lines). The worker pipeline still needs its own complete review.

**Validation boundary:** The database was parsed and its inventory counted directly from the current GitHub file. No malware samples were executed and no test suite was run for this documentation update.


## Update — pushed commit review (9 Dec 2026, second pass)

**Commit reviewed:** `53835909136dd9dab8999058cf9e04e86a0889ab` — `refactor(ui): remove unused ScansPage import in tests`.

### Commit disposition

- The source change in `tests/conftest_ui.py` removes a local `ScansPage` import from the fixture. The fixture navigates through `main_window._navigate_to_page("scans")` and retrieves the registered page from `main_window.pages`; this is a reasonable reduction of an unused import and does not alter production scanning code.
- `assets/manifest.json` only receives a generated timestamp update.
- **Repository hygiene finding SA-04 — unrelated test-run transcript committed as a public asset (Low).** The commit adds `public/assets/aistudio/Paste_December_09__2026_-_12_01PM_9f0e465b`, a 682-line Windows pytest/coverage transcript whose contents identify the Spider Manager project, its runner paths and its test results. This is unrelated to Simple Antivirus runtime assets and should not be shipped from the public assets directory. Remove it and add an appropriate ignore/workflow rule for pasted logs and generated test output.

**Validation boundary:** The commit contains no production engine, detector, quarantine, updater or service code changes. The committed transcript is not evidence of Simple Antivirus test results; it records a Spider Manager run and includes a failing Spider Manager test. No new Simple Antivirus test run is claimed here. SA-01 through SA-03 remain unresolved unless separately fixed in source/data.


## Latest commit re-audit — 9 Dec 2026

**Commit:** `c7fb5639409a27be93b9844ba60edd3129502fe4` — `refactor(engine): implement lazy loading for package exports`.  
**Changed files:** `sentinel/engine/__init__.py`, `sentinel/engine/intelligence/__init__.py`.

### Review

Both package initializers replace eager imports with a `_LAZY_EXPORTS` map and module-level `__getattr__`. On first attribute access, the target module is imported, the export is cached in `globals()`, and unknown names raise `AttributeError`. `__all__` retains the public export set and `__dir__` exposes it for introspection. This is a conventional lazy-export pattern and the diff preserves the names previously exported.

**CI evidence:** The Sentinel CI workflow for this exact commit completed successfully. No new production defect was confirmed in this commit. Add/retain a small API compatibility test for direct imports, `from sentinel.engine import *`, `from sentinel.engine.intelligence import ...`, and unknown attributes so future export-map edits cannot silently break consumers.

**Disposition:** No prior SA finding is fixed by this import refactor. SA-01 through SA-04 remain open as previously documented. No local test suite was executed during this review.
