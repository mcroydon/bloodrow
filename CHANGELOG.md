# Changelog

All notable changes to `bloodrow` are documented here.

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
