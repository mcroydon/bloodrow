#!/usr/bin/env python3
"""v0.3.2 Conformance Probe for bloodrow:
1. Per-tenant disk quota enforcement (--max-db-bytes -> 413 Payload Too Large on both native REST and D1 v4).
2. Physical BLRF WAL-frame replication across 2 bloodrow nodes + mock bloodpact KV server
   verifying bit-identical replica values for nondeterministic RANDOM() & CURRENT_TIMESTAMP writes!
3. Automatic bloodpact op-log compaction (DELETE /v1/kv/br_log_<db>_<seq>) after durable b4 snapshot upload!
"""

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url: str, method: str = "GET", payload=None, headers=None):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def wait_health(port: int, timeout: float = 10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, _ = http_json(f"http://127.0.0.1:{port}/_bloodrow/health")
            if code == 200:
                return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"bloodrow on port {port} did not become healthy")


class MockClusterState:
    """In-process mock of bloodpact KV/CAS + b4 S3 endpoints so CI needs zero external binaries!"""

    def __init__(self):
        self.lock = threading.Lock()
        self.kv = {}
        self.deleted_keys = []
        self.s3_objs = {}


def start_mock_bloodpact(state: MockClusterState):
    port = free_port()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, obj: dict):
            body = (json.dumps(obj) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path.startswith("/v1/kv/"):
                key = path[len("/v1/kv/"):]
                with state.lock:
                    if key in state.kv:
                        self._send(200, {"found": True, "value": state.kv[key]})
                    else:
                        self._send(200, {"found": False})
                return
            self._send(404, {"ok": False})

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            clen = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(clen).decode("utf-8", errors="replace")
            if path.startswith("/v1/kv/"):
                key = path[len("/v1/kv/"):]
                with state.lock:
                    state.kv[key] = body
                self._send(200, {"ok": True})
                return
            self._send(404, {"ok": False})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            clen = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(clen).decode("utf-8", errors="replace")
            if path.startswith("/v1/cas/"):
                key = path[len("/v1/cas/"):]
                expected = qs.get("expected", [None])[0]
                with state.lock:
                    cur = state.kv.get(key)
                    if (expected is None and cur is None) or (expected is not None and cur == expected):
                        state.kv[key] = body
                        self._send(200, {"swapped": True})
                    else:
                        self._send(200, {"swapped": False})
                return
            self._send(404, {"ok": False})

        def do_DELETE(self):
            path = urllib.parse.urlparse(self.path).path
            if path.startswith("/v1/kv/"):
                key = path[len("/v1/kv/"):]
                with state.lock:
                    if key in state.kv:
                        del state.kv[key]
                        state.deleted_keys.append(key)
                self._send(200, {"ok": True, "deleted": True})
                return
            self._send(404, {"ok": False})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def start_mock_b4(state: MockClusterState):
    port = free_port()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_PUT(self):
            clen = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(clen)
            with state.lock:
                state.s3_objs[self.path] = body
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            with state.lock:
                data = state.s3_objs.get(self.path)
            if data is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def main():
    br_bin = sys.argv[1] if len(sys.argv) > 1 else "./target/bloodrow"
    if not os.path.exists(br_bin):
        raise SystemExit(f"bloodrow binary not found: {br_bin}")

    tmp = tempfile.mkdtemp(prefix="bloodrow_wal_quota_")
    procs = []
    state = MockClusterState()
    bp_srv, bp_port = start_mock_bloodpact(state)
    b4_srv, b4_port = start_mock_b4(state)

    def spawn(cmd):
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(p)
        return p

    try:
        # 1. Start primary + replica bloodrow nodes wired to mock bloodpact & b4
        p1 = free_port()
        p2 = free_port()
        d1 = os.path.join(tmp, "node1")
        d2 = os.path.join(tmp, "node2")

        spawn([
            br_bin, "server",
            "--listen", f"127.0.0.1:{p1}",
            "--data", d1,
            "--name", "primary",
            "--bloodpact", f"127.0.0.1:{bp_port}",
            "--b4", f"127.0.0.1:{b4_port}",
            "--b4-bucket", "br-snaps",
            "--d1-compat",
        ])
        spawn([
            br_bin, "server",
            "--listen", f"127.0.0.1:{p2}",
            "--data", d2,
            "--name", "replica",
            "--bloodpact", f"127.0.0.1:{bp_port}",
            "--b4", f"127.0.0.1:{b4_port}",
            "--b4-bucket", "br-snaps",
            "--readonly",
        ])
        wait_health(p1)
        wait_health(p2)

        b1 = f"http://127.0.0.1:{p1}"
        b2 = f"http://127.0.0.1:{p2}"

        # Probe 1: Nondeterministic RANDOM() + CURRENT_TIMESTAMP triggers BLRF physical WAL-frame replication!
        code, _ = http_json(f"{b1}/v1/databases", "POST", {"name": "nondet"})
        assert code == 201, f"create db failed: {code}"

        code, r_ddl = http_json(
            f"{b1}/v1/databases/nondet/query",
            "POST",
            {"sql": "CREATE TABLE events (id INTEGER PRIMARY KEY, rnd INTEGER NOT NULL, ts TEXT NOT NULL)"},
        )
        assert code == 200, f"ddl failed: {code} {r_ddl}"

        code, r_ins1 = http_json(
            f"{b1}/v1/databases/nondet/query",
            "POST",
            {"sql": "INSERT INTO events (id, rnd, ts) VALUES (1, RANDOM(), CURRENT_TIMESTAMP)"},
        )
        assert code == 200, f"nondet insert 1 failed: {code} {r_ins1}"

        code, r_ins2 = http_json(
            f"{b1}/v1/databases/nondet/query",
            "POST",
            {"sql": "INSERT INTO events (id, rnd, ts) VALUES (2, RANDOM(), datetime('now'))"},
        )
        assert code == 200, f"nondet insert 2 failed: {code} {r_ins2}"
        bm = r_ins2["meta"]["bookmark"]

        # Verify bloodpact log entries for seq 2 and 3 carry __wal_frames_b64!
        with state.lock:
            assert "__wal_frames_b64" in state.kv.get("br_log_nondet_2", ""), "seq 2 should use BLRF WAL frames"
            assert "__wal_frames_b64" in state.kv.get("br_log_nondet_3", ""), "seq 3 should use BLRF WAL frames"

        # Read from BOTH primary and replica (using session bookmark) -> exact identical RANDOM() & timestamps!
        code, p_rows = http_json(f"{b1}/v1/databases/nondet/query", "POST", {"sql": "SELECT id, rnd, ts FROM events ORDER BY id"})
        assert code == 200
        code, r_rows = http_json(
            f"{b2}/v1/databases/nondet/query",
            "POST",
            {"sql": "SELECT id, rnd, ts FROM events ORDER BY id", "bookmark": bm},
        )
        assert code == 200, f"replica catchup failed: {code} {r_rows}"
        assert p_rows["rows"] == r_rows["rows"], f"replica diverged! primary={p_rows['rows']} replica={r_rows['rows']}"
        assert len(p_rows["rows"]) == 2
        print(f"[PASS] 1/4 Physical BLRF WAL-frame replication converged bit-identically on RANDOM()+CURRENT_TIMESTAMP: {p_rows['rows']}")

        # Probe 2: Snapshot upload to b4 automatically compacts superseded bloodpact br_log_* keys!
        code, snap_resp = http_json(f"{b1}/v1/databases/nondet/snapshots", "POST", {"id": "snap_compact_1"})
        assert code == 201, f"snapshot failed: {code} {snap_resp}"
        assert snap_resp["snapshot"]["stored_in_b4"] is True

        with state.lock:
            assert "br_log_nondet_1" not in state.kv, "br_log_nondet_1 was not compacted!"
            assert "br_log_nondet_2" not in state.kv, "br_log_nondet_2 was not compacted!"
            assert "br_log_nondet_3" not in state.kv, "br_log_nondet_3 was not compacted!"
            assert len(state.deleted_keys) >= 3

        code, stats = http_json(f"{b1}/_bloodrow/stats")
        assert code == 200
        assert stats["wal_frames_replicated"] >= 2, f"expected wal_frames_replicated >= 2, got {stats}"
        assert stats["compacted_ops_total"] >= 3, f"expected compacted_ops_total >= 3, got {stats}"
        print(f"[PASS] 2/4 Snapshot auto-compacted bloodpact op-log (compacted_ops_total={stats['compacted_ops_total']}, wal_frames_replicated={stats['wal_frames_replicated']})")

        # Probe 3: Fresh replica hydrates from b4 snapshot even after op-log 1..3 was compacted!
        p3 = free_port()
        d3 = os.path.join(tmp, "node3")
        spawn([
            br_bin, "server",
            "--listen", f"127.0.0.1:{p3}",
            "--data", d3,
            "--name", "replica_fresh",
            "--bloodpact", f"127.0.0.1:{bp_port}",
            "--b4", f"127.0.0.1:{b4_port}",
            "--b4-bucket", "br-snaps",
            "--readonly",
        ])
        wait_health(p3)
        code, r3_rows = http_json(
            f"http://127.0.0.1:{p3}/v1/databases/nondet/query",
            "POST",
            {"sql": "SELECT id, rnd, ts FROM events ORDER BY id", "bookmark": bm},
        )
        assert code == 200, f"fresh replica hydration after compaction failed: {code} {r3_rows}"
        assert r3_rows["rows"] == p_rows["rows"]
        print("[PASS] 3/4 Fresh replica hydrated cleanly from b4 snapshot after op-log compaction")

        # Probe 4: Per-tenant disk quota (--max-db-bytes) enforces 413 Payload Too Large!
        pq = free_port()
        dq = os.path.join(tmp, "node_quota")
        spawn([
            br_bin, "server",
            "--listen", f"127.0.0.1:{pq}",
            "--data", dq,
            "--name", "quota_node",
            "--max-db-bytes", "32768",
            "--d1-compat",
        ])
        wait_health(pq)
        bq = f"http://127.0.0.1:{pq}"

        code, _ = http_json(f"{bq}/v1/databases", "POST", {"name": "tiny"})
        assert code == 201
        code, _ = http_json(f"{bq}/v1/databases/tiny/query", "POST", {"sql": "CREATE TABLE blobs (id INTEGER PRIMARY KEY, body TEXT)"})
        assert code == 200

        big_text = "X" * 40_000
        code, q_err = http_json(
            f"{bq}/v1/databases/tiny/query",
            "POST",
            {"sql": "INSERT INTO blobs (id, body) VALUES (1, ?)", "params": [big_text]},
        )
        assert code == 413, f"expected 413 quota_exceeded on native REST, got {code} {q_err}"
        assert q_err.get("error") == "quota_exceeded"

        # Also verify D1 v4 route maps QuotaExceeded -> 413 with code 7413
        code, d1_err = http_json(
            f"{bq}/client/v4/accounts/local/d1/database/tiny/query",
            "POST",
            {"sql": "INSERT INTO blobs (id, body) VALUES (2, ?)", "params": [big_text]},
        )
        assert code == 413, f"expected 413 on D1 v4 route, got {code} {d1_err}"
        assert d1_err["errors"][0]["code"] == 7413
        print("[PASS] 4/4 Per-tenant --max-db-bytes disk quota enforced (413 on native REST & D1 v4)")

        print("ALL 4/4 bloodrow v0.3.2 WAL-FRAME, COMPACTION & QUOTA PROBES PASSED!")
    finally:
        bp_srv.shutdown()
        b4_srv.shutdown()
        for p in procs:
            try:
                p.kill()
                p.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
