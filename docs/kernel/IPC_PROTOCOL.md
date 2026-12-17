# Driver-to-Service & Engine IPC Protocol Specification

## Design Principles

- **Schema Authority**: `protocol/driver_messages.schema.json` and `protocol/policy.schema.json`.
- **No Raw File Content Over IPC**: The driver and service transmit bounded file *identity and path metadata* (`<= 4096` bytes total message envelope). User-mode `SentinelEngine` opens and hashes files through standard permission-checked file APIs.
- **Fail-Closed Validation**: Unknown `protocol_version`, invalid `message_type`, negative or out-of-range `payload_length`, non-terminated strings, or invalid enums are rejected immediately with explicit status codes (`invalid_version`, `invalid_length`, `invalid_type`, `malformed_payload`).

## Envelope Fields

| Field | Type | Constraints | Semantics |
|---|---|---|---|
| `protocol_version` | `uint32` | Must equal `2` | Rejects mismatched driver/service/engine builds. |
| `message_type` | `enum` | `file_event`, `mock_event`, `policy_query`, `policy_decision`, `policy_snapshot_push`, `health_query`, `health_report`, `ack`, `error`, `event_poll`, `event_empty`, `process_event` | Explicit operation discriminator. |
| `payload_length` | `uint32` | `0 <= payload_length <= 4096` | Bounded envelope size; prevents pool/heap exhaustion. |
| `request_id` | `string` (`[A-Za-z0-9_.:-]{1,64}`) | Required | Per-message unique identifier for ack/reply correlation. |
| `correlation_id` | `string` (`[A-Za-z0-9_.:-]{1,64}`) | Required | Groups related file events (e.g., `create` -> `write` -> `rename`). |
| `timestamp_utc_ns` | `uint64` | `> 0` (UTC nanoseconds since Unix epoch) | Monotonic event ordering & staleness detection. |
| `flags` | `uint32` | Bitmask (`0x01` execute intent, `0x02` modified on close, `0x04` rename, `0x08` reparse point, `0x10` alternate data stream) | Lightweight operation metadata. |
| `status_code` | `enum` | `ok`, `timeout_fallback`, `queue_overflow`, `invalid_version`, `invalid_length`, `invalid_type`, `malformed_payload`, `unauthorized_client`, `policy_rejected`, `engine_unavailable`, `disconnected` | Explicit state reporting (never silent loss). |
| `file_identity` | object (optional for health/ack/process_event) | `path` (`<= 1024`), `volume_serial`, `file_id`, `size_bytes`, `mtime_ns`, `is_reparse_point`, `is_ads` | Used for TOCTOU revalidation before scan or policy decision. |

## Binary C Framing (`native/sentinel_service/include/sentinel_protocol.h`)

- Magic header `0x4C544E53` (`"SNTL"` little-endian) + `protocol_version` (`2`) + fixed-width little-endian fields, capped at `SENTINEL_MAX_IPC_FRAME_BYTES` (`4096` payload + fixed header).
- Length-prefixed JSON framing over `\\.\pipe\SentinelCoreIPC` uses a 4-byte unsigned little-endian length prefix (`<= 8192` bytes) followed by UTF-8 JSON conforming to `protocol/driver_messages.schema.json`.

## Timeout & Disconnect Semantics

1. **Driver -> Service `policy_query`**: Bounded wait `<= policy.decision_deadline_ms` (hard ceiling `250 ms`). On timeout or disconnected port, driver executes `timeout_fallback` (`allow_and_log` or `audit_and_queue`), increments `timeout_fallbacks`, and queues async inspection.
2. **Service -> Engine**: Bounded queue (`SENTINEL_SVC_MAX_QUEUE`); if saturated, increments `overflow_drops` and reports `status_code = "queue_overflow"` cleanly without blocking I/O.
3. **Client Disconnect**: Service cleans up client state immediately, retains bounded telemetry counters, and resumes accepting authorized reconnects cleanly.


## Process lifecycle events

The native service emits `process_event` messages without `file_identity`.
Their JSON payload contains `process_event` (`create`, `image_load`, or
`exit`), `process_id`, `create_time_100ns` (the kernel process creation
timestamp in 100-ns units), `parent_process_id`, `image_path`, and
`timestamp_utc_ns`. The Python engine uses PID plus creation timestamp as the
process-instance key, so stale lifecycle records cannot be applied to a later
process that reused the same PID. Image-load events carry the same process
creation timestamp as the owning process.


## Protocol version compatibility

Version 2 changes the fixed-size driver record ABI by adding process creation
time and parent PID, and adds the `process_event` message type. Version 1 and
version 2 driver/service binaries are not wire-compatible: install and start
matching driver and service builds together. A version mismatch or record-size
mismatch is rejected rather than interpreted using the wrong field offsets.

## File-to-process correlation

Ordinary `file_event` messages retain their `file_identity` and may also carry
a `process_context` payload object with `process_id` and
`create_time_100ns`. The minifilter captures the requestor process (not merely
the callback worker's current PID), and the service forwards that generation
identity. The engine attaches the file path to an active process only when both
PID and creation timestamp match; missing, stale, or mismatched context is
left uncorrelated rather than guessed.
