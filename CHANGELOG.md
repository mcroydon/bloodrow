# Changelog

All notable changes to `bloodrow` are documented here.

## [0.3.2] - 2026-12-29

### Added
- **Page-Level SQLite WAL-Frame / Page-Diff Physical Replication (`pkg/proto/wal_frames.blood`, `pkg/engine`):**
  - Pure sans-I/O `BLRF` binary page-diff codec with BLAKE3-128 full-database integrity verification and nondeterministic SQL detector (`RANDOM()`, `RANDOMBLOB()`, `CURRENT_TIMESTAMP`, `DATETIME()`, `STRFTIME()`, `UNIXEPOCH()`, etc.).
  - Automatically upgrades nondeterministic writes (or all writes when `--wal-frames` / `wal_frame_replication = true` is set) to physical SQLite page-diff frames in `bloodpact`, guaranteeing bit-for-bit identical replica convergence.
- **Automatic `bloodpact` Op-Log Compaction (`pkg/engine`, `pkg/engine/sync.blood`):**
  - Once a snapshot is durably uploaded to `b4` and recorded in `bloodpact`, superseded `br_log_<db>_<seq>` entries are automatically deleted via `DELETE /v1/kv/...`, exposing `compacted_ops_total` and `wal_frames_replicated` in `/_bloodrow/stats`.
- **Per-Tenant Disk & Query Quotas (`--max-db-bytes`, `--query-timeout-ms`, `--snapshot-interval`):**
  - Enforces `PRAGMA max_page_count` plus pre-write/post-write disk byte limits (`413 Payload Too Large` / `quota_exceeded`) and wall-clock query execution deadlines (`504 Gateway Timeout` / `query_timeout`) across both native REST and Cloudflare D1 v4 routes.
- **CI Probe (`tools/conformance/wal_quota_probe.py`):** Verifies disk quota enforcement (`413`), physical WAL-frame replication on nondeterministic `RANDOM()` / `CURRENT_TIMESTAMP` writes across 2 `bloodrow` nodes + `bloodpact` (bit-identical values), and `b4`-backed `bloodpact` op-log compaction (`br_log_*` keys reclaimed).

## [0.3.1] - 2026-12-29

### Added
- **Opt-In Cloudflare D1 v4 REST Compatibility Layer (`--d1-compat` / `d1_compat = true`):**
  - Pure sans-I/O route parser and D1 JSON encoders in `pkg/proto/d1.blood` (`parse_d1_route`, `encode_d1_query_json`, `encode_d1_batch_json`, `encode_d1_db_json`, `encode_d1_db_list_json`, `encode_d1_error_json`) reusable by both standalone `bloodrow server` and embedded `bloodmist`.
  - Mounts `/client/v4/accounts/:account_id/d1/database[/:db[/(query|raw|batch)]]` when `--d1-compat` is enabled (returns `404` when disabled), preserving Bearer token ACLs, SQL guardrails, `x-d1-bookmark` session bookmarks, HRW write forwarding over Peer mTLS 1.3, and OpenTelemetry spans.
  - Added `tools/conformance/d1_compat_probe.py` (`7/7` probes passing, `11/11` unit tests, `0` lint findings) wired into `.github/workflows/ci.yml`.

## [0.3.0] - 2026-12-29

### Added
- **Pure-Blood Peer mTLS 1.3 (`pkg/engine/peer_mtls.blood`, `pkg/server/tls.blood`):** Full TLS 1.3 (`pkg/tls`) + in-tunnel `MTLS1`/`AUTH1` CA-verified X.509 client-certificate challenge-response authentication (`--peer-ca`, `--peer-cert`, `--peer-key`, `--peer-sni`, plus `.toml`/`.yml`/`.json` config support) across `bloodrow` HRW write-forwarding hops, with zero FFI and `0 unsafe`. Untrusted peer certificates are rejected before any HTTP/SQL traffic is parsed.
- **End-to-End OpenTelemetry Tracing (`pkg/server/otel.blood`):** Pure-Blood `pkg/otel` W3C `traceparent` extraction, response header echo, forwarded-hop trace propagation, and OTLP/HTTP JSON span export (`OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME`, `db.system=sqlite`).
- **Live Peer mTLS 1.3 + OTEL Conformance Probe (`tools/conformance/mtls_otel_probe.py`):** Wired into `.github/workflows/ci.yml`, verifying trusted peer mTLS health, untrusted rogue-CA rejection, live Blood-to-Blood HRW write forwarding over Peer mTLS 1.3, and OTLP/HTTP JSON trace delivery (`5/5` probes + full conformance suite + `10/10` unit tests + `0` lint findings).

## [0.2.0] - 2026-12-29

### Performance (482× Single-Write Speedup, 347× Batch Speedup)
- **Linear `bsqlite.Database` Handle Pool (`pkg/engine`):** `RowStore` now caches up to 64 open, healthy `bsqlite.Database` handles (`open_rw_trusted_with_key` + WAL + `PRAGMA synchronous = NORMAL`) with a cached `SipKey`, evicting/checkpointing cleanly before snapshots, exports, restores, and drops. Exposes `pool_hits` / `pool_misses` in `/_bloodrow/stats`.
- **O(N) `std.bytes.Bytes` JSON Serialization (`pkg/proto`):** Replaced O(N²) string concatenation across `encode_query_result_json`, `encode_query_request_json`, `encode_batch_request_json`, and `json_escape`, plus pre-escaped column keys once per result set.
- **Benchmark Harness (`tools/bench/bloodrow_bench.py`):** Reproducible Keep-Alive benchmarks on Apple Silicon improved from `22.2` → **`10,713 req/s`** single INSERTs (`482×`), `209.6` → **`72,647 rows/s`** atomic 10-stmt batches (`347×`), `1,602` → **`4,144 req/s`** 200-row SELECTs (`2.6×`), and `4,744` → **`9,826–11,461 req/s`** point SELECTs (`p50 = 0.09 ms`).

### Security Hardening
- **Hardened Single-Pass SQL Lexer (`rowproto.classify_sql`):** Closed comment-quote desync bypasses (`-- '\nATTACH DATABASE ...`, `/* ' */ ATTACH ...`), `VACUUM INTO` host file write, stacked multi-statement bypasses (`SELECT 1; DROP TABLE ...`), unclosed comments/strings, `PRAGMA` function-call write arguments (`PRAGMA writable_schema(1)`), and oversized SQL (`> 256 KiB`).
- **Tenant-Scoped Bearer Tokens (`rowconfig` + `rowserver`):** Optional `databases = ["app", ...]` allowlist on `[[tokens]]` enforcing strict per-database tenant ACLs (`403 db_forbidden`).
- **Forwarding Loop & Internal Cluster Auth:** Added `X-Bloodrow-Hop: 1` loop detection (`508 Loop Detected`) and `--cluster-token` (`X-Bloodrow-Cluster-Token` constant-time verification) on forwarded peer hops.
- **Parser Fuzzing:** Added adversarial fuzz tests in `pkg/proto/proto_tests.blood` and live security regression probes in `tools/conformance/bloodrow_probe.py`.

### Distributed Consistency & Jepsen Verification
- **Two-Phase Fenced Distributed Writes (`BEGIN IMMEDIATE` → SQL → `bloodpact` CAS → `COMMIT`/`ROLLBACK`):** Prevents SQL constraint violations from polluting the `bloodpact` op log and rolls back cleanly on CAS fencing conflicts.
- **Atomic In-SQLite `_bloodrow_meta` Sequence Persistence:** Persists `seq` inside the same SQLite transaction as every replicated write so `SIGKILL` crashes can never cause catalog-vs-database sequence drift on restart.
- **Automatic HRW Primary Failover:** When the HRW primary is `SIGKILL`ed with `bloodpact` enabled, surviving nodes automatically fail over and catch up from `bloodpact`/`b4` with zero split-brain.
- **Jepsen Chaos Suite (`tools/jepsen/bloodrow_jepsen.py`):** 7-process live cluster (`3× bloodrow` + `3× bloodpact` + `b4`) verifying exact `$5,000` bank-transfer conservation under concurrent load + `SIGKILL` primary failover & restart, 20/20 cross-node monotonic session bookmark linearizability, and BLAKE3 silent bit-flip detection + remote `b4` PITR verified by C `sqlite3` `PRAGMA integrity_check`.

## [0.1.1] - 2026-12-29

### Changed
- Renamed library packages to collision-free names (`rowproto`, `rowconfig`, `rowstore`, `rowserver`) so `bloodrow` can be embedded directly alongside `b4` (`engine`), `bloodkey` (`store`), `bloodbal` (`h1`), and `petard` (`daemon`) inside unified Blood hosts like `bloodmist`.

## [0.1.0] - 2026-12-29

### Added
- **Pure-Blood SQLite 3 Engine (`pkg/engine`, `pkg/proto`):**
  - Embeddable multi-tenant `RowStore` built on Blood `0.0.26` first-party zero-FFI `bsqlite`.
  - Parameterized SQL queries covering all 5 SQLite storage classes (`Null`, `Int`, `Real`, `Text`, `Blob`), atomic transactional `/batch` with automatic rollback on failure, idempotent `_bloodrow_migrations` tracking, and raw `.sqlite` file export verified against standard C `sqlite3`.
  - SQL safety guardrails blocking `ATTACH DATABASE` / `LOAD_EXTENSION`, strict database & snapshot identifier validation, and constant-time Bearer token authentication.
- **Scale-Up Distributed Mode (`pkg/engine/sync.blood`):**
  - Deterministic HRW Rendezvous primary placement with transparent primary write forwarding (`X-Bloodrow-Forwarded`).
  - `bloodpact` Multi-VSR + PAR CAS-fenced monotonic sequence & replicated write log.
  - Session bookmarks (`<db>:<seq>`) enabling read-your-writes catch-up on read replicas via `b4` snapshot hydration + `bloodpact` log replay.
  - `b4` AWS SigV4 snapshot upload & BLAKE3-verified Point-in-Time Restore.
- **HTTP/1.1 Keep-Alive & Native Pure-Blood TLS 1.3 Server (`pkg/server`):**
  - Non-blocking `std.sys.Poll` server with Slowloris header/idle timeouts, 16 KiB header cap (`431`), and 16 MiB body cap (`413`).
- **Multi-Format Config (`pkg/config`):** `.toml`, `.yml`/`.yaml`, and `.json` config parsing with multi-token read-write / read-only RBAC.
- **Built-In CLI & Live TUI (`app/bloodrow`):** `db`, `query`, `migrate`, `snapshot` subcommands plus `bloodrow --top` live terminal dashboard.
- **Conformance Suite & CI/Release:** Live HTTP, C `sqlite3` interop, verified-CA TLS 1.3, CLI, and 6-process distributed (`bloodrow` + `bloodpact` + `b4`) probe (`tools/conformance/bloodrow_probe.py`) + Ubuntu/macOS GitHub Actions CI & Release workflows.
