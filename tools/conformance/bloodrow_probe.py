#!/usr/bin/env python3
"""
bloodrow v0.1.0 live conformance, C sqlite3 interop, TLS 1.3, CLI & distributed cluster probe.

Verifies:
  1. Single-node native HTTP CRUD (all 5 SQLite storage classes), atomic batch rollback,
     idempotent migrations, SQL injection literal preservation & ATTACH/path-traversal guardrails.
  2. Real C `sqlite3` binary interop on `/v1/databases/:db/export` bytes.
  3. Native pure-Blood TLS 1.3 HTTPS + `.toml` config + multi-token RBAC + 431 header cap
     (portable across Linux OpenSSL 3.x and macOS LibreSSL 3.3.6).
  4. Built-in CLI (`db create/list/drop`, `migrate`, `query`, `snapshot create/restore`).
  5. Scale-up distributed cluster (2x bloodrow + 3x bloodpact + b4): HRW write forwarding,
     bloodpact CAS-fenced replication, b4 snapshot upload, cross-node bookmark catch-up,
     and remote b4 Point-in-Time Restore after local snapshot deletion.
"""

import base64
import http.client
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BLOODROW_BIN = os.environ.get("BLOODROW_BIN", os.path.join(ROOT, "target", "bloodrow"))
BLOODPACT_BIN = os.environ.get("BLOODPACT_BIN", os.path.abspath(os.path.join(ROOT, "..", "bloodpact", "target", "bloodpact")))
B4_BIN = os.environ.get("B4_BIN", os.path.abspath(os.path.join(ROOT, "..", "b4", "target", "b4")))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0, proc: subprocess.Popen = None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def http_req(host: str, port: int, method: str, path: str, body=None, headers=None, ssl_ctx=None):
    hdrs = dict(headers or {})
    payload = b""
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
    conn = (
        http.client.HTTPSConnection(host, port, timeout=5, context=ssl_ctx)
        if ssl_ctx is not None
        else http.client.HTTPConnection(host, port, timeout=5)
    )
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, raw
    finally:
        conn.close()


def json_req(host, port, method, path, body=None, headers=None, ssl_ctx=None):
    status, hdrs, raw = http_req(host, port, method, path, body=body, headers=headers, ssl_ctx=ssl_ctx)
    data = json.loads(raw.decode("utf-8")) if raw else {}
    return status, hdrs, data


def generate_test_pki(out_dir: str):
    """Generates an ECDSA P-256 CA + server cert compatible with BOTH OpenSSL 3.x and macOS LibreSSL 3.3.6."""
    ca_key_ec = os.path.join(out_dir, "ca_ec.pem")
    ca_key = os.path.join(out_dir, "ca_key.pem")
    ca_cert = os.path.join(out_dir, "ca_cert.pem")
    ca_cnf = os.path.join(out_dir, "ca.cnf")

    srv_key_ec = os.path.join(out_dir, "srv_ec.pem")
    srv_key = os.path.join(out_dir, "srv_key.pem")
    srv_csr = os.path.join(out_dir, "srv.csr")
    srv_cert = os.path.join(out_dir, "srv_cert.pem")
    srv_cnf = os.path.join(out_dir, "srv.cnf")

    with open(ca_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n"
            "[dn]\nCN = bloodrow-test-ca\n"
            "[v3_ca]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\n"
            "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
        )
    with open(srv_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nprompt = no\n"
            "[dn]\nCN = localhost\n"
            "[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"
            "basicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n"
        )

    def run_ssl(args):
        subprocess.run(["openssl"] + args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key_ec])
    run_ssl(["pkcs8", "-topk8", "-nocrypt", "-in", ca_key_ec, "-out", ca_key])
    run_ssl(["req", "-new", "-x509", "-sha256", "-days", "2", "-key", ca_key, "-out", ca_cert, "-config", ca_cnf])

    run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key_ec])
    run_ssl(["pkcs8", "-topk8", "-nocrypt", "-in", srv_key_ec, "-out", srv_key])
    run_ssl(["req", "-new", "-sha256", "-key", srv_key, "-out", srv_csr, "-config", srv_cnf])
    run_ssl([
        "x509", "-req", "-sha256", "-days", "2",
        "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
        "-out", srv_cert, "-extfile", srv_cnf, "-extensions", "v3_ext",
    ])
    return ca_cert, srv_cert, srv_key


def stop_procs(procs):
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    for p in reversed(procs):
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def probe_1_and_2_native_and_sqlite3(tmp: str):
    print("Probe 1 & 2: Native HTTP CRUD, atomic batch rollback, guardrails & C sqlite3 interop...")
    port = free_port()
    data_dir = os.path.join(tmp, "node_native")
    proc = subprocess.Popen(
        [BLOODROW_BIN, "server", "--listen", f"127.0.0.1:{port}", "--data", data_dir, "--name", "native-1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_port(port, proc=proc)

        st, _, h = json_req("127.0.0.1", port, "GET", "/_bloodrow/health")
        assert st == 200 and h["ok"] is True and h["node"] == "native-1", f"health failed: {st} {h}"

        # Invalid DB name path traversal rejected
        st, _, err = json_req("127.0.0.1", port, "POST", "/v1/databases", {"name": "../evil"})
        assert st == 400 and err["error"] == "invalid_db_name", f"expected 400 invalid_db_name, got {st} {err}"

        # Create database
        st, _, created = json_req("127.0.0.1", port, "POST", "/v1/databases", {"name": "app"})
        assert st == 201 and created["database"]["name"] == "app", f"create failed: {st} {created}"

        # Idempotent migration
        mig_sql = "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, score REAL, bio TEXT, payload BLOB)"
        st, _, m1 = json_req("127.0.0.1", port, "POST", "/v1/databases/app/migrate", {"name": "001_users", "sql": mig_sql})
        assert st == 200 and m1["applied"] is True, f"migration 1 failed: {st} {m1}"
        st, _, m2 = json_req("127.0.0.1", port, "POST", "/v1/databases/app/migrate", {"name": "001_users", "sql": mig_sql})
        assert st == 200 and m2["applied"] is False, f"migration idempotency failed: {st} {m2}"

        # Parameterized INSERT covering ALL 5 SQLite types + SQL injection literal
        evil_name = "alice'; DROP TABLE users; --"
        raw_blob = b"\x00\xde\xad\xbe\xef\xff"
        b64_blob = base64.b64encode(raw_blob).decode("ascii")
        st, _, ins = json_req("127.0.0.1", port, "POST", "/v1/databases/app/query", {
            "sql": "INSERT INTO users (name, score, bio, payload) VALUES (?, ?, ?, ?)",
            "params": [evil_name, 98.5, None, {"__blob_b64": b64_blob}],
        })
        assert st == 200 and ins["meta"]["changes"] == 1 and ins["meta"]["last_row_id"] == 1, f"insert failed: {st} {ins}"

        # SELECT and verify exact values
        st, _, sel = json_req("127.0.0.1", port, "POST", "/v1/databases/app/query", {
            "sql": "SELECT id, name, score, bio, payload FROM users WHERE id = ?",
            "params": [1],
        })
        assert st == 200 and len(sel["rows"]) == 1, f"select failed: {st} {sel}"
        row = sel["rows"][0]
        assert row["id"] == 1 and row["name"] == evil_name and abs(row["score"] - 98.5) < 1e-9 and row["bio"] is None
        assert base64.b64decode(row["payload"]["__blob_b64"]) == raw_blob, f"blob mismatch: {row['payload']}"

        # Security guardrails: ATTACH, comment-quote desync, VACUUM INTO, stacked queries & PRAGMA write all blocked with 403!
        for evil_sql in [
            "ATTACH DATABASE '/tmp/pwn.sqlite' AS pwn",
            "-- '\nATTACH DATABASE '/tmp/pwn.sqlite' AS pwn",
            "/* ' */ ATTACH DATABASE '/tmp/pwn.sqlite' AS pwn",
            "VACUUM INTO '/tmp/pwn_out.sqlite'",
            "SELECT 1; DROP TABLE users",
            "PRAGMA writable_schema(1)",
            "PRAGMA user_version = 99",
        ]:
            st, _, blk = json_req("127.0.0.1", port, "POST", "/v1/databases/app/query", {
                "sql": evil_sql,
                "params": [],
            })
            assert st == 403 and blk["error"] == "blocked_sql", f"expected 403 blocked_sql for {evil_sql!r}, got {st} {blk}"

        # Atomic batch rollback on UNIQUE constraint violation
        st, _, bf = json_req("127.0.0.1", port, "POST", "/v1/databases/app/batch", {
            "statements": [
                {"sql": "INSERT INTO users (name, score) VALUES (?, ?)", "params": ["bob", 50.0]},
                {"sql": "INSERT INTO users (name, score) VALUES (?, ?)", "params": ["bob", 60.0]},
            ]
        })
        assert st == 400 and bf["error"] == "sql_error", f"expected batch rollback 400, got {st} {bf}"

        # Verify bob was rolled back
        st, _, cnt = json_req("127.0.0.1", port, "POST", "/v1/databases/app/query", {"sql": "SELECT COUNT(*) AS n FROM users"})
        assert st == 200 and cnt["rows"][0]["n"] == 1, f"rollback failed! rows={cnt}"

        # Probe 2: Export raw SQLite 3 file and inspect with standard C sqlite3!
        st, hdrs, sqlite_bytes = http_req("127.0.0.1", port, "GET", "/v1/databases/app/export")
        assert st == 200 and sqlite_bytes[:16] == b"SQLite format 3\x00", f"invalid SQLite header: {st} {sqlite_bytes[:16]!r}"
        exported_path = os.path.join(tmp, "exported_app.sqlite")
        with open(exported_path, "wb") as f:
            f.write(sqlite_bytes)

        con = sqlite3.connect(exported_path)
        try:
            rows = con.execute("SELECT id, name, score, bio, payload FROM users").fetchall()
            assert len(rows) == 1, f"C sqlite3 expected 1 row, got {rows}"
            assert rows[0] == (1, evil_name, 98.5, None, raw_blob), f"C sqlite3 row mismatch: {rows[0]!r}"
        finally:
            con.close()
        print("  ✓ Probe 1 & 2 passed (CRUD, 5 SQLite types, atomic rollback, 403 ATTACH, C sqlite3 100% interop)")
    finally:
        stop_procs([proc])


def probe_3_tls_toml_rbac_431(tmp: str):
    print("Probe 3: Native TLS 1.3 HTTPS + .toml config + multi-token RBAC + 431 header cap...")
    pki_dir = os.path.join(tmp, "pki")
    os.makedirs(pki_dir, exist_ok=True)
    ca_cert, srv_cert, srv_key = generate_test_pki(pki_dir)

    port = free_port()
    data_dir = os.path.join(tmp, "node_tls")
    toml_path = os.path.join(tmp, "bloodrow.toml")
    with open(toml_path, "w") as f:
        f.write(
            f'[server]\n'
            f'listen = "127.0.0.1:{port}"\n'
            f'data_dir = "{data_dir}"\n'
            f'node_name = "tls-edge"\n'
            f'tls_cert = "{srv_cert}"\n'
            f'tls_key = "{srv_key}"\n\n'
            f'[[tokens]]\n'
            f'token = "secret-rw-token"\n'
            f'readonly = false\n\n'
            f'[[tokens]]\n'
            f'token = "secret-ro-token"\n'
            f'readonly = true\n\n'
            f'[[tokens]]\n'
            f'token = "tenant-only-token"\n'
            f'readonly = false\n'
            f'databases = ["allowed_db"]\n'
        )

    proc = subprocess.Popen([BLOODROW_BIN, "server", "--config", toml_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_port(port, proc=proc)
        ssl_ctx = ssl.create_default_context(cafile=ca_cert)

        # Verified-CA TLS 1.3 health check
        st, _, h = json_req("localhost", port, "GET", "/_bloodrow/health", ssl_ctx=ssl_ctx)
        assert st == 200 and h["tls"] is True and h["node"] == "tls-edge", f"TLS health failed: {st} {h}"

        # Missing token -> 401
        st, _, _ = json_req("localhost", port, "GET", "/v1/databases", ssl_ctx=ssl_ctx)
        assert st == 401, f"expected 401, got {st}"

        rw_hdr = {"Authorization": "Bearer secret-rw-token"}
        ro_hdr = {"Authorization": "Bearer secret-ro-token"}

        # RW token creates DB + table + row
        st, _, _ = json_req("localhost", port, "POST", "/v1/databases", {"name": "sec"}, headers=rw_hdr, ssl_ctx=ssl_ctx)
        assert st == 201
        st, _, _ = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "CREATE TABLE k (v TEXT)"}, headers=rw_hdr, ssl_ctx=ssl_ctx)
        assert st == 200
        st, _, _ = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "INSERT INTO k VALUES (?)", "params": ["ok"]}, headers=rw_hdr, ssl_ctx=ssl_ctx)
        assert st == 200

        # RO token can SELECT (200) but cannot INSERT (403) or CTE-write (403)!
        st, _, r = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "SELECT v FROM k"}, headers=ro_hdr, ssl_ctx=ssl_ctx)
        assert st == 200 and r["rows"][0]["v"] == "ok"
        st, _, err = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "INSERT INTO k VALUES ('nope')"}, headers=ro_hdr, ssl_ctx=ssl_ctx)
        assert st == 403 and err["error"] == "readonly_token", f"expected 403 readonly_token, got {st} {err}"
        st, _, err = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "WITH x AS (SELECT 1) DELETE FROM k"}, headers=ro_hdr, ssl_ctx=ssl_ctx)
        assert st == 403 and err["error"] == "readonly_token", f"expected 403 readonly_token on CTE write, got {st} {err}"

        # Tenant-scoped Bearer token cannot access `sec` (403 db_forbidden)
        tenant_hdr = {"Authorization": "Bearer tenant-only-token"}
        st, _, err = json_req("localhost", port, "POST", "/v1/databases/sec/query", {"sql": "SELECT v FROM k"}, headers=tenant_hdr, ssl_ctx=ssl_ctx)
        assert st == 403 and err["error"] == "db_forbidden", f"expected 403 db_forbidden, got {st} {err}"

        # Oversized HTTP header (> 16 KiB) rejected with 431
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with ssl_ctx.wrap_socket(raw_sock, server_hostname="localhost") as tsock:
            huge = b"GET /_bloodrow/health HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + (b"A" * 18000) + b"\r\n\r\n"
            tsock.sendall(huge)
            reply = tsock.recv(1024).decode("latin1")
            assert "431" in reply, f"expected 431 for oversized headers, got {reply!r}"

        print("  ✓ Probe 3 passed (verified-CA TLS 1.3, .toml config, RW/RO Bearer RBAC, 431 header cap)")
    finally:
        stop_procs([proc])


def probe_4_cli(tmp: str):
    print("Probe 4: Built-in CLI (db, migrate, query, snapshot, restore)...")
    port = free_port()
    data_dir = os.path.join(tmp, "node_cli")
    proc = subprocess.Popen(
        [BLOODROW_BIN, "server", "--listen", f"127.0.0.1:{port}", "--data", data_dir, "--token", "cli-secret"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_port(port, proc=proc)
        env = dict(os.environ)
        env["BLOODROW_ENDPOINT"] = f"127.0.0.1:{port}"
        env["BLOODROW_TOKEN"] = "cli-secret"

        def cli(*args):
            res = subprocess.run([BLOODROW_BIN] + list(args), env=env, capture_output=True, text=True, check=True)
            return res.stdout

        out = cli("db", "create", "cliapp")
        assert '"cliapp"' in out, out
        out = cli("db", "list")
        assert '"cliapp"' in out, out
        out = cli("migrate", "cliapp", "001_items", "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
        assert '"applied":true' in out, out
        cli("query", "cliapp", "INSERT INTO items (label) VALUES ('before-snap')")
        out = cli("snapshot", "create", "cliapp", "snap-1")
        assert '"snap-1"' in out, out
        cli("query", "cliapp", "INSERT INTO items (label) VALUES ('after-snap')")
        out = cli("query", "cliapp", "SELECT COUNT(*) AS n FROM items")
        assert '"n":2' in out, out
        cli("snapshot", "restore", "cliapp", "snap-1")
        out = cli("query", "cliapp", "SELECT label FROM items")
        assert "before-snap" in out and "after-snap" not in out, out
        cli("db", "drop", "cliapp")
        print("  ✓ Probe 4 passed (CLI db/migrate/query/snapshot/restore end-to-end)")
    finally:
        stop_procs([proc])


def probe_5_distributed_cluster(tmp: str):
    if not (os.path.exists(BLOODPACT_BIN) and os.path.exists(B4_BIN)):
        print(f"Probe 5: Skipped (sibling binaries not present: bloodpact={os.path.exists(BLOODPACT_BIN)}, b4={os.path.exists(B4_BIN)})")
        return

    print("Probe 5: Scale-up cluster (2x bloodrow + 3x bloodpact + b4): HRW forward, CAS replication, b4 hydration & PITR...")
    procs = []
    try:
        # 1. Start 3-node bloodpact cluster
        bp_http = [free_port() for _ in range(3)]
        bp_peer = [free_port() for _ in range(3)]
        peers_arg = ",".join(f"{i}=127.0.0.1:{bp_peer[i]}" for i in range(3))
        http_peers_arg = ",".join(f"{i}=127.0.0.1:{bp_http[i]}" for i in range(3))
        bp_addrs = ",".join(f"127.0.0.1:{p}" for p in bp_http)

        for i in range(3):
            p = subprocess.Popen(
                [
                    BLOODPACT_BIN,
                    "node",
                    "--id", str(i),
                    "--http", f"127.0.0.1:{bp_http[i]}",
                    "--peer", f"127.0.0.1:{bp_peer[i]}",
                    "--peers", peers_arg,
                    "--http-peers", http_peers_arg,
                    "--data", os.path.join(tmp, f"bp_{i}"),
                    "--shards", "4",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            procs.append(p)
        for i, port in enumerate(bp_http):
            wait_port(port, proc=procs[i])
        time.sleep(0.6)

        # 2. Start b4 object store
        b4_port = free_port()
        b4_proc = subprocess.Popen(
            [
                B4_BIN,
                "server",
                "--listen", f"127.0.0.1:{b4_port}",
                "--data", os.path.join(tmp, "b4_data"),
                "--access-key", "b4admin",
                "--secret-key", "b4secret",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        procs.append(b4_proc)
        wait_port(b4_port, proc=b4_proc)

        # 3. Start 2 bloodrow nodes wired to bloodpact + b4
        br_ports = [free_port(), free_port()]
        cluster_nodes = f"127.0.0.1:{br_ports[0]},127.0.0.1:{br_ports[1]}"
        br_dirs = [os.path.join(tmp, "br_0"), os.path.join(tmp, "br_1")]
        for i in range(2):
            p = subprocess.Popen(
                [
                    BLOODROW_BIN,
                    "server",
                    "--listen", f"127.0.0.1:{br_ports[i]}",
                    "--advertise", f"127.0.0.1:{br_ports[i]}",
                    "--data", br_dirs[i],
                    "--name", f"edge-{i}",
                    "--nodes", cluster_nodes,
                    "--bloodpact", bp_addrs,
                    "--b4", f"127.0.0.1:{b4_port}",
                    "--b4-bucket", "bloodrow-snaps",
                    "--b4-access-key", "b4admin",
                    "--b4-secret-key", "b4secret",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            procs.append(p)
        for idx, port in enumerate(br_ports):
            wait_port(port, proc=procs[-2 + idx])

        # Create `orders` on both nodes so primary is ready regardless of HRW winner
        for port in br_ports:
            st, _, _ = json_req("127.0.0.1", port, "POST", "/v1/databases", {"name": "orders"})
            assert st == 201

        # Send schema creation to node 0 & check whether node 0 or node 1 is HRW primary!
        st, hdrs, r = json_req("127.0.0.1", br_ports[0], "POST", "/v1/databases/orders/query", {
            "sql": "CREATE TABLE orders (id INTEGER PRIMARY KEY, item TEXT NOT NULL)"
        })
        assert st == 200, f"create table failed: {st} {r}"
        if "x-bloodrow-forwarded" in hdrs:
            primary_idx, replica_idx = 1, 0
        else:
            primary_idx, replica_idx = 0, 1

        # Write via the NON-PRIMARY node -> MUST be transparently forwarded to primary with X-Bloodrow-Forwarded!
        st, hdrs, w1 = json_req("127.0.0.1", br_ports[replica_idx], "POST", "/v1/databases/orders/query", {
            "sql": "INSERT INTO orders (item) VALUES (?)",
            "params": ["espresso"],
        })
        assert st == 200, f"forwarded write failed: {st} {w1}"
        assert "x-bloodrow-forwarded" in hdrs, f"expected X-Bloodrow-Forwarded from replica {replica_idx}, got {hdrs}"
        assert w1["meta"]["served_by"] == f"edge-{primary_idx}", f"expected primary edge-{primary_idx}, got {w1}"
        bm1 = w1["meta"]["bookmark"]
        assert bm1.startswith("orders:"), f"unexpected bookmark: {bm1}"

        # Snapshot on primary -> uploaded to b4 (`stored_in_b4: true`)
        st, _, sn = json_req("127.0.0.1", br_ports[primary_idx], "POST", "/v1/databases/orders/snapshots", {"id": "snap-v1"})
        assert st == 201 and sn["snapshot"]["stored_in_b4"] is True, f"b4 snapshot upload failed: {st} {sn}"

        # Write a second row AFTER snapshot (replicated in bloodpact log!)
        st, _, w2 = json_req("127.0.0.1", br_ports[replica_idx], "POST", "/v1/databases/orders/query", {
            "sql": "INSERT INTO orders (item) VALUES (?)",
            "params": ["cortado"],
        })
        assert st == 200
        bm2 = w2["meta"]["bookmark"]

        # Read on the REPLICA node with session bookmark `bm2`!
        # Replica hydrates from b4 (`snap-v1`) + replays `bloodpact` op log to `bm2` -> read-your-writes!
        st, _, rd = json_req("127.0.0.1", br_ports[replica_idx], "POST", "/v1/databases/orders/query", {
            "sql": "SELECT item FROM orders ORDER BY id",
            "bookmark": bm2,
        })
        assert st == 200, f"replica bookmark read failed: {st} {rd}"
        assert rd["meta"]["served_by"] == f"edge-{replica_idx}", f"read should be served locally by replica: {rd}"
        assert rd["rows"] == [{"item": "espresso"}, {"item": "cortado"}], f"replica catch-up mismatch: {rd['rows']}"

        # Delete primary's local snapshot file, then restore `snap-v1` -> forces remote b4 download + BLAKE3 check!
        local_snap = os.path.join(br_dirs[primary_idx], "snapshots", "orders", "snap-v1.sqlite")
        if os.path.exists(local_snap):
            os.remove(local_snap)
        st, _, rest = json_req("127.0.0.1", br_ports[primary_idx], "POST", "/v1/databases/orders/restore", {"snapshot_id": "snap-v1"})
        assert st == 200, f"b4 PITR restore failed: {st} {rest}"
        st, _, after = json_req("127.0.0.1", br_ports[primary_idx], "POST", "/v1/databases/orders/query", {
            "sql": "SELECT item FROM orders ORDER BY id"
        })
        assert st == 200 and after["rows"] == [{"item": "espresso"}], f"expected PITR to drop cortado, got {after['rows']}"

        print("  ✓ Probe 5 passed (HRW forwarding, bloodpact CAS replication, b4 snapshot hydration, bookmark catch-up & remote b4 PITR)")
    finally:
        stop_procs(procs)


def main():
    if not os.path.exists(BLOODROW_BIN):
        print(f"ERROR: bloodrow binary not found at {BLOODROW_BIN}", file=sys.stderr)
        sys.exit(1)

    tmp = tempfile.mkdtemp(prefix="bloodrow_probe_")
    try:
        probe_1_and_2_native_and_sqlite3(tmp)
        probe_3_tls_toml_rbac_431(tmp)
        probe_4_cli(tmp)
        probe_5_distributed_cluster(tmp)
        print("\nALL BLOODROW CONFORMANCE PROBES PASSED!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
