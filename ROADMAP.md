# bloodrow Roadmap & Backlog

## v0.1.0 (Shipped)
- [x] Pure-Blood multi-tenant SQLite 3 engine (`pkg/engine`, `pkg/proto`) on zero-FFI `bsqlite`
- [x] Scale-down zero-socket embeddable API (`engine.Config.local`) + scale-up HRW forwarding, `bloodpact` CAS replication, session bookmarks, and `b4` snapshot hydration & PITR
- [x] HTTP/1.1 Keep-Alive + native pure-Blood TLS 1.3 server (`pkg/server`) with multi-token RBAC
- [x] `.toml` / `.yml` / `.json` config (`pkg/config`), built-in CLI (`db`, `query`, `migrate`, `snapshot`), and `bloodrow --top` TUI
- [x] Live C `sqlite3` interop, TLS 1.3, CLI, and multi-node (`bloodrow` + `bloodpact` + `b4`) conformance suite

## Next Priorities (Backlog)

### 1. Jepsen Distributed Consistency & Fault-Injection Testing
- [ ] **Jepsen Nemesis & Linearizability Suite (`tools/jepsen/`):**
  - Multi-node `bloodrow` + 3-node `bloodpact` + `b4` chaos harness injecting asymmetric network partitions, process `SIGKILL` crashes, clock skew, and primary failover during concurrent writes and bookmark reads.
  - Strict serializability / linearizability verification (register, bank-transfer conservation, and append-list workloads) ensuring zero split-brain writes, zero lost committed transactions, and monotonic session bookmark guarantees across primary handoffs.
  - Automated crash-recovery checks verifying WAL checkpoint integrity, `bloodpact` CAS fencing under stale-primary races, and `b4` snapshot fallback after local disk wipe or silent bit-flip corruption.

### 2. Security Audit & Hardening Pass
- [ ] **Comprehensive Security Review:**
  - Deep parser fuzzing across HTTP framing, JSON `Cursor` parameter decoding, SQL comment/lexer classification (`ATTACH`, `DETACH`, `PRAGMA`, CTE write bypasses, multi-statement injection attempts), and bookmark parsing.
  - Per-database query execution timeouts, row/result byte caps, and configurable max DB size quotas (`PRAGMA max_page_count`) to isolate noisy or hostile tenants.
  - Peer-to-peer mTLS / HMAC-signed internal write forwarding (`X-Bloodrow-Internal-Sig`) and scoped per-database Bearer tokens (tenant-bound ACLs).
  - Constant-time audit across all auth paths, TLS handshake resource budgets, and connection/IP rate limiting.

### 3. Performance Benchmarking & Optimization Sweep
- [ ] **Connection Pooling & Cached `bsqlite.Database` Handles:**
  - Replace open/close-per-query with an LRU pool of open `bsqlite.Database` handles + WAL-mode caching so local & embedded queries drop from milliseconds to sub-100µs.
- [ ] **Prepared Statement Caching & Zero-Copy JSON Encoding:**
  - Reuse prepared statements per database and stream JSON responses directly into `std.bytes.Bytes` buffers to eliminate intermediate string concatenation on large result sets.
- [ ] **Benchmark Harness (`tools/bench/`):**
  - Reproducible latency (`p50`/`p95`/`p99`) and throughput benchmarks comparing embedded zero-socket `RowStore`, standalone HTTP/TLS `bloodrow`, distributed 3-node replicated mode, and native C `sqlite3` / HTTP SQLite baselines.

### 4. Distributed Storage & Ecosystem Enhancements
- [ ] **Page-Level WAL Frame Streaming:** Replicate SQLite WAL frames directly (in addition to logical SQL batches) to handle nondeterministic SQL functions (`RANDOM()`, `CURRENT_TIMESTAMP`) identically across replicas.
- [ ] **Background Continuous Archiving & Compaction:** Asynchronous `b4` snapshot uploads and automatic `bloodpact` op-log truncation past durable checkpoints.
- [ ] **OpenTelemetry Observability:** OTLP traces and metrics for query latency, cache hit rates, replication lag, and `b4` snapshot durability.
- [ ] **Direct Wasm/MicroVM SQL Binding (`bloodmist` / `petard`):** Expose zero-socket host functions so Blood/Wasm/Lua workers running in `bloodmist` can execute parameterized `bloodrow` queries without HTTP serialization.
