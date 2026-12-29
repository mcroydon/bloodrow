#!/usr/bin/env python3
"""
Jepsen-style Distributed Consistency & Fault-Injection Suite for `bloodrow`.

Spawns a live 7-process cluster:
  - 3x `bloodrow` edge SQLite nodes (HRW placement + write forwarding + automatic failover)
  - 3x `bloodpact` Multi-VSR + PAR consensus nodes (CAS-fenced per-DB sequence & op log)
  - 1x `b4` object store (BLAKE3-verified point-in-time snapshots & fast hydration)

Runs three brutal nemesis workloads:
  1. Bank-Transfer Conservation under Concurrent Clients + `SIGKILL` Primary Failover & Restart
  2. Read-Your-Writes & Monotonic Session Bookmark Linearizability across Node Crashes
  3. Silent Snapshot Bit-Flip Detection (BLAKE3) + Disk Wipe + Remote `b4` PITR + C `sqlite3` integrity_check
"""

import concurrent.futures
import http.client
import json
import os
import random
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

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


def json_req(port: int, method: str, path: str, body=None, headers=None, timeout: float = 4.0):
    hdrs = dict(headers or {})
    payload = b""
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rh, json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


def raw_req(port: int, method: str, path: str):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class JepsenCluster:
    def __init__(self, tmp: str):
        self.tmp = tmp
        self.bp_http = [free_port() for _ in range(3)]
        self.bp_peer = [free_port() for _ in range(3)]
        self.b4_port = free_port()
        self.br_ports = [free_port() for _ in range(3)]
        self.bp_procs = [None, None, None]
        self.b4_proc = None
        self.br_procs = [None, None, None]

        self.peers_arg = ",".join(f"{i}=127.0.0.1:{self.bp_peer[i]}" for i in range(3))
        self.http_peers_arg = ",".join(f"{i}=127.0.0.1:{self.bp_http[i]}" for i in range(3))
        self.bp_addrs = ",".join(f"127.0.0.1:{p}" for p in self.bp_http)
        self.cluster_nodes = ",".join(f"127.0.0.1:{p}" for p in self.br_ports)
        self.cluster_token = "jepsen-internal-secret"

    def start_bp(self, idx: int):
        p = subprocess.Popen(
            [
                BLOODPACT_BIN, "node",
                "--id", str(idx),
                "--http", f"127.0.0.1:{self.bp_http[idx]}",
                "--peer", f"127.0.0.1:{self.bp_peer[idx]}",
                "--peers", self.peers_arg,
                "--http-peers", self.http_peers_arg,
                "--data", os.path.join(self.tmp, f"bp_{idx}"),
                "--shards", "4",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.bp_procs[idx] = p
        wait_port(self.bp_http[idx], proc=p)

    def kill_bp(self, idx: int):
        p = self.bp_procs[idx]
        if p is not None and p.poll() is None:
            p.send_signal(signal.SIGKILL)
            p.wait(timeout=3)

    def start_b4(self):
        p = subprocess.Popen(
            [
                B4_BIN, "server",
                "--listen", f"127.0.0.1:{self.b4_port}",
                "--data", os.path.join(self.tmp, "b4_data"),
                "--access-key", "b4admin",
                "--secret-key", "b4secret",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.b4_proc = p
        wait_port(self.b4_port, proc=p)

    def start_br(self, idx: int):
        p = subprocess.Popen(
            [
                BLOODROW_BIN, "server",
                "--listen", f"127.0.0.1:{self.br_ports[idx]}",
                "--advertise", f"127.0.0.1:{self.br_ports[idx]}",
                "--data", os.path.join(self.tmp, f"br_{idx}"),
                "--name", f"edge-{idx}",
                "--nodes", self.cluster_nodes,
                "--cluster-token", self.cluster_token,
                "--bloodpact", self.bp_addrs,
                "--b4", f"127.0.0.1:{self.b4_port}",
                "--b4-bucket", "jepsen-snaps",
                "--b4-access-key", "b4admin",
                "--b4-secret-key", "b4secret",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.br_procs[idx] = p
        wait_port(self.br_ports[idx], proc=p)

    def kill_br(self, idx: int):
        p = self.br_procs[idx]
        if p is not None and p.poll() is None:
            p.send_signal(signal.SIGKILL)
            p.wait(timeout=3)

    def start_all(self):
        for i in range(3):
            self.start_bp(i)
        time.sleep(0.6)
        self.start_b4()
        for i in range(3):
            self.start_br(i)

    def stop_all(self):
        for p in self.br_procs + [self.b4_proc] + self.bp_procs:
            if p is not None and p.poll() is None:
                p.terminate()
        for p in self.br_procs + [self.b4_proc] + self.bp_procs:
            if p is not None:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()


def test_1_bank_conservation_under_sigkill_failover(cl: JepsenCluster):
    print("Jepsen 1: Bank-transfer conservation under concurrent load + SIGKILL primary failover & restart...")
    # Create `bank` on node 0 only; other nodes auto-bootstrap via bloodpact on failover/read!
    st, _, _ = json_req(cl.br_ports[0], "POST", "/v1/databases", {"name": "bank"})
    assert st == 201

    # Initialize 5 accounts with $1,000 each ($5,000 total) + transfers audit log
    init_stmts = [
        {"sql": "CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance >= 0))"},
        {"sql": "CREATE TABLE transfers (tx_id TEXT PRIMARY KEY, src INTEGER, dst INTEGER, amt INTEGER)"},
    ] + [
        {"sql": "INSERT INTO accounts (id, balance) VALUES (?, ?)", "params": [i, 1000]}
        for i in range(5)
    ]
    st, hdrs, r = json_req(cl.br_ports[0], "POST", "/v1/databases/bank/batch", {"statements": init_stmts})
    assert st == 200, f"bank init failed: {st} {r}"
    # Identify which node is HRW primary for `bank`
    served_by = r["results"][0]["meta"]["served_by"]
    primary_idx = int(served_by.split("-")[1])
    surviving_idxs = [i for i in range(3) if i != primary_idx]
    print(f"  [setup] HRW primary for `bank` is edge-{primary_idx}; total balance = $5000")

    acked_txs = []
    latest_seq = [int(r["results"][0]["meta"]["bookmark"].split(":")[1])]
    lock = threading.Lock()
    stop_flag = threading.Event()
    rng = random.Random(2026)

    def do_transfer(tx_num: int):
        src = rng.randrange(5)
        dst = (src + rng.randrange(1, 5)) % 5
        amt = rng.randint(1, 25)
        tx_id = f"tx-{tx_num}"
        stmts = [
            {"sql": "UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?", "params": [amt, src, amt]},
            {"sql": "UPDATE accounts SET balance = balance + ? WHERE id = ?", "params": [amt, dst]},
            {"sql": "INSERT INTO transfers (tx_id, src, dst, amt) VALUES (?, ?, ?, ?)", "params": [tx_id, src, dst, amt]},
        ]
        # Round-robin across ALL 3 bloodrow nodes (with brief retry during VSR view-change election!)
        order = [tx_num % 3, (tx_num + 1) % 3, (tx_num + 2) % 3]
        for attempt in range(4):
            for node_idx in order:
                try:
                    s, _, resp = json_req(cl.br_ports[node_idx], "POST", "/v1/databases/bank/batch", {"statements": stmts}, timeout=3.0)
                    if s == 200 and resp.get("ok"):
                        bm = resp["results"][0]["meta"]["bookmark"]
                        seq = int(bm.split(":")[1])
                        with lock:
                            acked_txs.append(tx_id)
                            if seq > latest_seq[0]:
                                latest_seq[0] = seq
                        return True
                except Exception:
                    continue
            time.sleep(0.25)
        return False

    # Phase A: Normal transfers across all 3 nodes
    for t in range(15):
        assert do_transfer(t), f"Phase A transfer {t} failed"

    # Nemesis 1: SIGKILL the HRW primary `bloodrow` node AND kill bloodpact node 2 (quorum 2/3 remains!)
    print(f"  [nemesis] SIGKILL bloodrow edge-{primary_idx} (HRW primary) + bloodpact node-2!")
    cl.kill_br(primary_idx)
    cl.kill_bp(2)

    # Phase B: Concurrent transfers while HRW primary is DEAD -> automatic HRW failover + bloodpact CAS fencing!
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(do_transfer, 100 + t) for t in range(25)]
        phase_b_ok = sum(1 for f in futs if f.result())
    assert phase_b_ok >= 15, f"expected >= 15 failover transfers to succeed, got {phase_b_ok}"
    print(f"  [failover] {phase_b_ok}/25 concurrent transfers committed while HRW primary was DEAD!")

    # Nemesis 2: Restart killed `bloodpact` node 2 & killed `bloodrow` primary!
    print(f"  [nemesis] Restarting bloodpact node-2 and bloodrow edge-{primary_idx}...")
    cl.start_bp(2)
    cl.start_br(primary_idx)
    time.sleep(0.5)

    # Phase C: More writes hitting the restarted primary (must catch up from bloodpact before committing!)
    for t in range(10):
        assert do_transfer(200 + t), f"Phase C post-restart transfer {t} failed"

    final_bm = f"bank:{latest_seq[0]}"
    print(f"  [verify] Checking conservation & audit log across ALL 3 nodes at bookmark `{final_bm}` ({len(acked_txs)} acked txs)...")
    for idx in range(3):
        st, _, q = json_req(cl.br_ports[idx], "POST", "/v1/databases/bank/query", {
            "sql": "SELECT id, balance FROM accounts ORDER BY id",
            "bookmark": final_bm,
        })
        assert st == 200, f"node edge-{idx} catch-up read failed: {st} {q}"
        bals = [row["balance"] for row in q["rows"]]
        assert len(bals) == 5 and all(b >= 0 for b in bals), f"edge-{idx} negative/missing account: {bals}"
        assert sum(bals) == 5000, f"CONSERVATION VIOLATION on edge-{idx}! sum={sum(bals)} bals={bals}"

        st, _, qt = json_req(cl.br_ports[idx], "POST", "/v1/databases/bank/query", {
            "sql": "SELECT tx_id FROM transfers",
            "bookmark": final_bm,
        })
        assert st == 200
        seen = {row["tx_id"] for row in qt["rows"]}
        missing = [tx for tx in acked_txs if tx not in seen]
        assert not missing, f"LOST ACKNOWLEDGED COMMITS on edge-{idx}: {missing[:5]}"

    print(f"  ✓ Jepsen 1 PASSED: exact $5,000 conservation & 0 lost commits across all 3 nodes ({len(acked_txs)} txs, primary SIGKILL failover + restart)")


def test_2_monotonic_bookmark_linearizability(cl: JepsenCluster):
    print("Jepsen 2: Read-your-writes & monotonic session bookmark linearizability across nodes...")
    st, _, _ = json_req(cl.br_ports[1], "POST", "/v1/databases", {"name": "reg"})
    assert st == 201
    st, _, _ = json_req(cl.br_ports[1], "POST", "/v1/databases/reg/query", {
        "sql": "CREATE TABLE reg (k INTEGER PRIMARY KEY, v INTEGER NOT NULL)"
    })
    assert st == 200
    st, _, _ = json_req(cl.br_ports[1], "POST", "/v1/databases/reg/query", {
        "sql": "INSERT INTO reg (k, v) VALUES (1, 0)"
    })
    assert st == 200

    prev_seq = 0
    for step in range(1, 21):
        write_node = step % 3
        read_node = (step + 1) % 3
        st, _, wr = json_req(cl.br_ports[write_node], "POST", "/v1/databases/reg/query", {
            "sql": "UPDATE reg SET v = ? WHERE k = 1",
            "params": [step],
        })
        assert st == 200, f"step {step} write failed: {st} {wr}"
        bm = wr["meta"]["bookmark"]
        seq = int(bm.split(":")[1])
        assert seq > prev_seq, f"NON-MONOTONIC BOOKMARK: {seq} <= {prev_seq}"
        prev_seq = seq

        # Immediately read from a DIFFERENT node using `X-Bloodrow-Bookmark` header!
        st, _, rd = json_req(
            cl.br_ports[read_node], "POST", "/v1/databases/reg/query",
            {"sql": "SELECT v FROM reg WHERE k = 1"},
            headers={"X-Bloodrow-Bookmark": bm},
        )
        assert st == 200, f"step {step} bookmark read failed on edge-{read_node}: {st} {rd}"
        val = rd["rows"][0]["v"]
        assert val == step, f"STALE READ on edge-{read_node} at bookmark {bm}: expected {step}, got {val}"

    print("  ✓ Jepsen 2 PASSED: 20/20 cross-node read-your-writes & strictly monotonic session bookmarks")


def test_3_snapshot_bitflip_and_b4_pitr(cl: JepsenCluster):
    print("Jepsen 3: Silent local snapshot bit-flip detection (BLAKE3) + disk wipe + remote b4 PITR...")
    st, _, _ = json_req(cl.br_ports[0], "POST", "/v1/databases", {"name": "vault"})
    assert st == 201
    st, _, r = json_req(cl.br_ports[0], "POST", "/v1/databases/vault/query", {
        "sql": "CREATE TABLE secrets (id INTEGER PRIMARY KEY, val TEXT)"
    })
    assert st == 200
    primary_idx = int(r["meta"]["served_by"].split("-")[1])

    st, _, _ = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/query", {
        "sql": "INSERT INTO secrets (val) VALUES (?)",
        "params": ["gold-state"],
    })
    assert st == 200

    # Take snapshot -> saved locally AND uploaded to `b4`!
    st, _, sn = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/snapshots", {"id": "golden"})
    assert st == 201 and sn["snapshot"]["stored_in_b4"] is True

    # Mutate DB after snapshot
    st, _, _ = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/query", {
        "sql": "INSERT INTO secrets (val) VALUES (?)",
        "params": ["corrupted-mutation"],
    })
    assert st == 200

    # Nemesis: Flip a byte in the local snapshot file!
    local_snap = os.path.join(cl.tmp, f"br_{primary_idx}", "snapshots", "vault", "golden.sqlite")
    with open(local_snap, "r+b") as f:
        f.seek(64)
        b0 = f.read(1)
        f.seek(64)
        f.write(bytes([b0[0] ^ 0xFF]))

    # Restore MUST reject the silently corrupted local snapshot via BLAKE3!
    st, _, err = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/restore", {"snapshot_id": "golden"})
    assert st == 500 and err.get("error") == "io_error", f"expected BLAKE3 rejection 500 io_error, got {st} {err}"

    # Nemesis: Delete local snapshot file completely -> restore MUST pull verified clean copy from `b4`!
    os.remove(local_snap)
    st, _, ok = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/restore", {"snapshot_id": "golden"})
    assert st == 200, f"remote b4 PITR restore failed: {st} {ok}"

    st, _, rd = json_req(cl.br_ports[primary_idx], "POST", "/v1/databases/vault/query", {"sql": "SELECT val FROM secrets"})
    assert st == 200 and rd["rows"] == [{"val": "gold-state"}], f"expected gold-state, got {rd}"

    # Export raw `.sqlite` and run real C `sqlite3` `PRAGMA integrity_check`!
    st, raw_sqlite = raw_req(cl.br_ports[primary_idx], "GET", "/v1/databases/vault/export")
    assert st == 200 and raw_sqlite[:16] == b"SQLite format 3\x00"
    exp = os.path.join(cl.tmp, "vault_recovered.sqlite")
    with open(exp, "wb") as f:
        f.write(raw_sqlite)
    con = sqlite3.connect(exp)
    try:
        ic = con.execute("PRAGMA integrity_check").fetchall()
        assert ic == [("ok",)], f"C sqlite3 integrity_check failed: {ic}"
        rows = con.execute("SELECT val FROM secrets").fetchall()
        assert rows == [("gold-state",)], f"C sqlite3 rows mismatch: {rows}"
    finally:
        con.close()

    print("  ✓ Jepsen 3 PASSED: silent bit-flip caught by BLAKE3, remote b4 PITR restored exact DB, C sqlite3 integrity_check == ok")


def main():
    for name, path in [("bloodrow", BLOODROW_BIN), ("bloodpact", BLOODPACT_BIN), ("b4", B4_BIN)]:
        if not os.path.exists(path):
            print(f"ERROR: missing {name} binary at {path}", file=sys.stderr)
            sys.exit(1)

    tmp = tempfile.mkdtemp(prefix="bloodrow_jepsen_")
    cl = JepsenCluster(tmp)
    try:
        cl.start_all()
        test_1_bank_conservation_under_sigkill_failover(cl)
        test_2_monotonic_bookmark_linearizability(cl)
        test_3_snapshot_bitflip_and_b4_pitr(cl)
        print("\nALL BLOODROW JEPSEN DISTRIBUTED CONSISTENCY TESTS PASSED!")
    finally:
        cl.stop_all()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
