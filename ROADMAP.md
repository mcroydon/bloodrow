# bloodrow Roadmap & Backlog

## v0.2.0 (Shipped)
- [x] **Jepsen Distributed Consistency & Fault-Injection Suite (`tools/jepsen/bloodrow_jepsen.py`):**
  - Live 7-process (`3× bloodrow` + `3× bloodpact` + `b4`) nemesis testing bank-transfer conservation under concurrent clients + `SIGKILL` primary & consensus failover/restart, cross-node monotonic session bookmark linearizability, and silent snapshot bit-flip detection (BLAKE3) + remote `b4` PITR verified by C `sqlite3` `PRAGMA integrity_check`.
  - Hardened two-phase fenced writes (`BEGIN IMMEDIATE` → `bloodpact` CAS → `COMMIT`/`ROLLBACK`), atomic in-SQLite `_bloodrow_meta` sequence tracking, and automatic HRW failover.
- [x] **Security Audit & Hardening Pass:**
  - Single-pass SQL lexer closing comment-quote desync (`-- '\nATTACH`), `VACUUM INTO`, stacked multi-statement (`; DROP`), `PRAGMA` write args, and oversized SQL (`> 256 KiB`), plus parser fuzz tests.
  - Per-database tenant-scoped Bearer tokens (`databases = [...]`), `X-Bloodrow-Hop` loop detection (`508`), and constant-time `--cluster-token` verification on forwarded peer hops.
- [x] **Performance Benchmarking & Optimization Sweep (`tools/bench/bloodrow_bench.py`):**
  - Linear `bsqlite.Database` handle pool (WAL + `synchronous = NORMAL` + cached `SipKey`) + O(N) `std.bytes.Bytes` JSON streaming -> **482× faster single INSERTs (`10,713 req/s`, `p50=0.09ms`)**, **347× faster 10-stmt batches (`72,647 rows/s`)**, and **9,826–11,461 req/s** point SELECTs (`p50=0.09ms`).

## v0.1.0 / v0.1.1 (Shipped)
- [x] Pure-Blood multi-tenant SQLite 3 engine (`rowstore`, `rowproto`) on zero-FFI `bsqlite`
- [x] Scale-down zero-socket embeddable API + scale-up HRW forwarding, `bloodpact` CAS replication, session bookmarks, and `b4` snapshot hydration & PITR
- [x] HTTP/1.1 Keep-Alive + native pure-Blood TLS 1.3 server (`rowserver`), `.toml`/`.yml`/`.json` config (`rowconfig`), CLI, and `bloodrow --top` TUI

## v0.3.0 – v0.3.3 (Shipped — Current)
- [x] **Pure-Blood Peer mTLS 1.3 (`v0.3.0`):** TLS 1.3 + `MTLS1`/`AUTH1` CA-verified mutual X.509 authentication across `bloodrow` TLS listeners and HRW write-forwarding hops (`--peer-ca`/`--peer-cert`/`--peer-key`/`--peer-sni`), verified by 2-node live probe (`tools/conformance/mtls_otel_probe.py`).
- [x] **OpenTelemetry Observability (`v0.3.0`):** Pure-Blood `pkg/otel` W3C `traceparent` echo/propagation and OTLP/HTTP JSON export (`db.system=sqlite`).
- [x] **Opt-In Cloudflare D1 v4 REST Compatibility Layer (`v0.3.1`):** `--d1-compat` / `d1_compat = true` mounting `/client/v4/accounts/:acct/d1/database[/:db[/(query|raw|batch)]]` with shared `pkg/proto/d1.blood` codecs, verified by `tools/conformance/d1_compat_probe.py` and embedded in `bloodmist v0.5.4`.
- [x] **Direct Wasm/MicroVM SQL Binding (`petard v0.3.3` + `bloodmist v0.5.1+`):** Zero-socket `sql_query` / `petard_sql_query` hypercalls inside `bloodmist` workers.
- [x] **Page-Level WAL-Frame Physical Replication (`v0.3.2`):** `BLRF` BLAKE3-verified page-diff replication in `pkg/proto/wal_frames.blood` automatically activated for nondeterministic SQL (`RANDOM()`, `CURRENT_TIMESTAMP`, etc.) or `--wal-frames`.
- [x] **Automatic `bloodpact` Op-Log Compaction (`v0.3.2`):** Automatic `DELETE /v1/kv/br_log_<db>_<seq>` pruning past durable `b4` snapshot checkpoints (`compacted_ops_total` telemetry).
- [x] **Per-Tenant Disk & Query Quotas (`v0.3.2`):** `--max-db-bytes` (`PRAGMA max_page_count` + pre/post-write check -> `413`) and `--query-timeout-ms` (`504`), verified by `tools/conformance/wal_quota_probe.py`.
- [x] **Per-Handle Prepared Statement LRU Cache (`v0.3.3`):** Caches up to 32 compiled `bsqlite.Statement` objects per pooled database handle (reusing via `clear_bindings` + `bind` + `step` + `reset`, with automatic schema-stamp invalidation and `stmt_cache_hits` / `stmt_cache_misses` telemetry).
