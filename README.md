# bloodrow

**Pure-Blood Serverless Edge SQLite Database Engine & Service** (`Blood 0.0.28`, `0 unsafe`, `0` lint findings) — built on Blood's zero-FFI first-party [`bsqlite`](https://github.com/anomalyco/blood) engine (real SQLite 3 `.sqlite` files readable by standard `sqlite3`), with **HTTP/2**, **statically-linked AWS-LC TLS 1.3 & Ed25519 Peer mTLS**, **opt-in Cloudflare D1 v4 REST compatibility (`--d1-compat`)**, and **OpenTelemetry**.

`bloodrow` scales **down** to zero-socket native embedded libraries inside [`bloodmist`](https://github.com/mcroydon/bloodmist) or single-binary standalone servers, and scales **up** to multi-node distributed clusters using HRW Rendezvous placement, transparent primary write forwarding, [`bloodpact`](https://github.com/mcroydon/bloodpact) Multi-VSR + PAR CAS-fenced replication, and [`b4`](https://github.com/mcroydon/b4) (`4+2` Reed-Solomon) point-in-time snapshots and fast replica hydration.

## Features

- **Zero-FFI Pure-Blood SQLite 3 (`bsqlite`):** Every database is a genuine `.sqlite` file on disk — export via `/v1/databases/:db/export` and inspect directly with standard `sqlite3`.
- **Scale-Down Native & Embeddable:** Import `bloodrow/pkg/proto` (`rowproto`) and `bloodrow/pkg/engine` (`rowstore`) directly with `rowstore.Config.local(data_dir)` for zero-socket, zero-network local execution (no FFI/TUI dependencies in library packages, and collision-free package names alongside `b4` and `bloodkey`).
- **Scale-Up Distributed Architecture:**
  - **HRW Rendezvous Primary Placement & Read-Only Replicas:** Deterministic per-database primary selection across `--cluster-nodes` with transparent HTTP write forwarding (`X-Bloodrow-Forwarded`) over **AWS-LC Ed25519 Peer mTLS 1.3**, plus `--readonly` public/edge read-replica mode.
  - **CAS-Fenced WAL-Frame Replication (`bloodpact`):** Authoritative per-database monotonic sequence numbers, `BLRF` WAL-frame replication (`--wal-frames`), and automatic `bloodpact` op-log compaction coordinated through `bloodpact` Multi-VSR + PAR consensus.
  - **Session Bookmarks (Read-Your-Writes):** Every query returns `meta.bookmark` (`<db>:<seq>`). Pass `bookmark` (body or `X-Bloodrow-Bookmark` header) on any read replica to guarantee catch-up before executing locally.
  - **Point-in-Time Snapshots & Fast Hydration (`b4`):** BLAKE3-verified `.sqlite` snapshots stored locally and uploaded via **AWS-LC SigV4** (`crypto.awslc`) to `b4` (`4+2` Reed-Solomon) for disaster recovery and rapid replica bootstrap.
- **SQL API, D1 Compat, Statement Cache & Tenant Guardrails:** Parameterized queries (`Null`, `Int`, `Real`, `Text`, `Blob` via `{"__blob_b64": "..."}`), per-handle `bsqlite.Statement` LRU cache, atomic transactional `/batch` with automatic rollback, idempotent `/migrate`, opt-in **Cloudflare D1 v4 REST compatibility** (`--d1-compat`), per-tenant `--max-db-bytes` (`413` on quota exceeded) & `--query-timeout-ms` guardrails, and default blocking of `ATTACH DATABASE` / `LOAD_EXTENSION`.
- **HTTP/2, Statically-Linked AWS-LC TLS 1.3, Observability & Multi-Token RBAC:** Multiplexed **HTTP/2 (`h2` ALPN + `h2c`)** + HTTP/1.1, statically-linked **AWS-LC TLS 1.3** (`tls.awslc`, zero dynamic `libssl`/`libcrypto` links), **OpenTelemetry** (`pkg/otel` W3C `traceparent` + OTLP/HTTP JSON), Prometheus `/metrics`, constant-time Bearer token RBAC (read-write / read-only), plus `.toml`, `.yml`/`.yaml`, and `.json` configuration files.
- **Built-In CLI & Live TUI:** `bloodrow db`, `bloodrow query`, `bloodrow migrate`, `bloodrow snapshot`, and `bloodrow --top` terminal telemetry dashboard.

## Quick Start

### Standalone Server (Scale-Down Native)

```bash
blood build bloodrow.main --opt 3 --lto thin -o target/bloodrow

./target/bloodrow server --listen 127.0.0.1:8200 --data ./data --token dev-secret
```

### Built-In CLI

```bash
export BLOODROW_ENDPOINT=127.0.0.1:8200
export BLOODROW_TOKEN=dev-secret

./target/bloodrow db create app
./target/bloodrow migrate app 001_users "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL)"
./target/bloodrow query app "INSERT INTO users (name) VALUES ('alice')"
./target/bloodrow query app "SELECT * FROM users"
./target/bloodrow snapshot create app before-v2
./target/bloodrow snapshot restore app before-v2
```

### Scale-Up Distributed Cluster (`bloodrow` + `bloodpact` + `b4`)

```bash
./target/bloodrow server \
  --listen 127.0.0.1:8201 \
  --advertise 127.0.0.1:8201 \
  --name edge-1 \
  --data ./data-edge-1 \
  --nodes 127.0.0.1:8201,127.0.0.1:8202 \
  --bloodpact 127.0.0.1:8101,127.0.0.1:8102,127.0.0.1:8103 \
  --b4 127.0.0.1:9000 \
  --b4-bucket bloodrow-snapshots \
  --b4-access-key b4admin \
  --b4-secret-key b4secret
```

### Configuration File (`.toml`, `.yml`/`.yaml`, `.json`)

```toml
[server]
listen = "127.0.0.1:8200"
data_dir = "./data"
node_name = "edge-1"
tls_cert = "/etc/bloodrow/cert.pem"
tls_key = "/etc/bloodrow/key.pem"

[cluster]
cluster_nodes = ["127.0.0.1:8201", "127.0.0.1:8202"]

[replication]
bloodpact_addrs = ["127.0.0.1:8101", "127.0.0.1:8102", "127.0.0.1:8103"]

[snapshots]
b4_endpoint = "127.0.0.1:9000"
b4_bucket = "bloodrow-snapshots"
snapshot_interval_ops = 500

[[tokens]]
token = "rw-secret"
readonly = false

[[tokens]]
token = "ro-secret"
readonly = true
```

## HTTP API Reference

| Method & Path | Description |
| :--- | :--- |
| `GET /_bloodrow/health`, `GET /_bloodrow/stats` | Node health, counters, replication & cluster telemetry |
| `GET /v1/databases` | List databases |
| `POST /v1/databases` | Create database (`{"name":"app"}`) |
| `GET /v1/databases/:db` | Inspect database metadata, sequence & bookmark |
| `DELETE /v1/databases/:db` | Drop database and delete `.sqlite` file |
| `POST /v1/databases/:db/query` | Execute parameterized SQL (`{"sql":"...","params":[...],"bookmark":"..."}`) |
| `POST /v1/databases/:db/batch` | Execute atomic SQL transaction (`{"statements":[...]}`) |
| `POST /v1/databases/:db/migrate` | Apply idempotent named schema migration (`{"name":"...","sql":"..."}`) |
| `GET /v1/databases/:db/snapshots` | List snapshots |
| `POST /v1/databases/:db/snapshots` | Take BLAKE3-verified snapshot (local + optional `b4` upload) |
| `POST /v1/databases/:db/restore` | Point-in-time restore (`{"snapshot_id":"..."}`) from local disk or `b4` |
| `GET /v1/databases/:db/export` | Download raw SQLite 3 database (`application/vnd.sqlite3`) |
| `POST /client/v4/accounts/:acct/d1/database/:db/query` | Opt-in Cloudflare D1 v4 REST query (`--d1-compat`) |
| `POST /client/v4/accounts/:acct/d1/database/:db/raw` | Opt-in Cloudflare D1 v4 raw array rows (`--d1-compat`) |
| `GET /metrics` | Prometheus text exposition (queries, statement cache, replication) |

## Performance (v0.2.0, Apple Silicon HTTP/1.1 Keep-Alive)

| Workload | Throughput | `p50` | `p99` |
| :--- | ---: | ---: | ---: |
| **Point SELECT** (500 reqs) | `9,826 – 11,461 req/s` | `0.08–0.09 ms` | `0.19–0.24 ms` |
| **200-Row SELECT** (JSON streaming) | `4,144 req/s` | `0.23 ms` | `0.32 ms` |
| **Single INSERT** (pooled WAL handle) | `10,713 req/s` | `0.09 ms` | `0.15 ms` |
| **10-Stmt Atomic Batch** | `72,647 rows/s` | `0.13 ms` | `0.19 ms` |

## Verification & Testing

```bash
blood check
blood lint
blood test
blood build bloodrow.main --opt 3 --lto thin -o target/bloodrow
python3 tools/conformance/bloodrow_probe.py
python3 tools/bench/bloodrow_bench.py
python3 tools/jepsen/bloodrow_jepsen.py   # requires sibling bloodpact & b4 binaries
```

## License

MIT License — Copyright (c) 2026 Matt Croydon. See [LICENSE](LICENSE).
