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

## Next Priorities (Backlog)

### 1. Storage & Replication Enhancements
- [ ] **Page-Level WAL Frame Streaming:** Replicate SQLite WAL frames directly (in addition to logical SQL batches) to handle nondeterministic SQL functions (`RANDOM()`, `CURRENT_TIMESTAMP`) identically across replicas.
- [ ] **Background Continuous Archiving & Compaction:** Asynchronous `b4` snapshot uploads and automatic `bloodpact` op-log truncation past durable checkpoints.
- [ ] **Per-Tenant Disk & Query Quotas:** Configurable `PRAGMA max_page_count` and wall-clock query execution timeouts per database.

### 2. Ecosystem & Observability
- [ ] **Prepared Statement LRU Cache:** Cache compiled `bsqlite.Statement` objects per pooled handle for repeated parameterized OLTP queries.
- [ ] **Peer-to-Peer mTLS:** Native pure-Blood TLS 1.3 mutual authentication between `bloodrow`, `bloodpact`, and `b4` nodes.
- [ ] **OpenTelemetry Observability:** OTLP traces and metrics for query latency, pool hit ratio, replication lag, and `b4` snapshot durability.
- [ ] **Direct Wasm/MicroVM SQL Binding (`bloodmist` / `petard`):** Expose zero-socket host functions so Blood/Wasm/Lua workers running in `bloodmist` can execute parameterized `bloodrow` queries without HTTP serialization.
