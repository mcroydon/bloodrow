#!/usr/bin/env python3
"""
Reproducible HTTP/1.1 Keep-Alive latency & throughput benchmark for `bloodrow`.

Measures:
  1. Point-lookup SELECT (`p50`, `p95`, `p99`, req/s)
  2. Multi-row SELECT (200 rows x 4 columns — stresses JSON serialization)
  3. Parameterized INSERT writes (`p50`, `p95`, `p99`, req/s)
  4. Atomic 10-statement `/batch` transaction throughput
"""

import http.client
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BLOODROW_BIN = os.environ.get("BLOODROW_BIN", os.path.join(ROOT, "target", "bloodrow"))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


def req(conn: http.client.HTTPConnection, method: str, path: str, body=None):
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    conn.request(method, path, body=payload, headers=hdrs)
    r = conn.getresponse()
    raw = r.read()
    if r.status not in (200, 201):
        raise RuntimeError(f"{method} {path} -> {r.status}: {raw!r}")
    return json.loads(raw.decode("utf-8"))


def pct(samples, p):
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = min(len(s) - 1, int(len(s) * p))
    return s[idx]


def run_bench():
    port = free_port()
    tmp = tempfile.mkdtemp(prefix="bloodrow_bench_")
    proc = subprocess.Popen(
        [BLOODROW_BIN, "server", "--listen", f"127.0.0.1:{port}", "--data", tmp, "--name", "bench-1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        req(conn, "POST", "/v1/databases", {"name": "bench"})
        req(conn, "POST", "/v1/databases/bench/query", {
            "sql": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL, tag TEXT)"
        })

        # Seed 200 rows via two 100-row batches
        for b in range(2):
            stmts = [
                {
                    "sql": "INSERT INTO items (name, score, tag) VALUES (?, ?, ?)",
                    "params": [f"item-{b*100+i}", float(i) * 1.25, f"tag-{i % 10}"],
                }
                for i in range(100)
            ]
            req(conn, "POST", "/v1/databases/bench/batch", {"statements": stmts})

        # Warmup
        for _ in range(10):
            req(conn, "POST", "/v1/databases/bench/query", {"sql": "SELECT id, name, score FROM items WHERE id = ?", "params": [42]})

        # 1. Point SELECT (500 requests)
        n_sel = 500
        lat_sel = []
        t0 = time.perf_counter()
        for i in range(n_sel):
            s0 = time.perf_counter()
            r = req(conn, "POST", "/v1/databases/bench/query", {
                "sql": "SELECT id, name, score, tag FROM items WHERE id = ?",
                "params": [(i % 200) + 1],
            })
            assert len(r["rows"]) == 1
            lat_sel.append((time.perf_counter() - s0) * 1000.0)
        dt_sel = time.perf_counter() - t0

        # 2. 200-row SELECT (100 requests — JSON encoding stress)
        n_scan = 100
        lat_scan = []
        t0 = time.perf_counter()
        for _ in range(n_scan):
            s0 = time.perf_counter()
            r = req(conn, "POST", "/v1/databases/bench/query", {
                "sql": "SELECT id, name, score, tag FROM items ORDER BY id"
            })
            assert len(r["rows"]) == 200
            lat_scan.append((time.perf_counter() - s0) * 1000.0)
        dt_scan = time.perf_counter() - t0

        # 3. Single INSERT writes (100 requests)
        n_wr = 100
        lat_wr = []
        t0 = time.perf_counter()
        for i in range(n_wr):
            s0 = time.perf_counter()
            req(conn, "POST", "/v1/databases/bench/query", {
                "sql": "INSERT INTO items (name, score, tag) VALUES (?, ?, ?)",
                "params": [f"wr-{i}", 42.5, "live"],
            })
            lat_wr.append((time.perf_counter() - s0) * 1000.0)
        dt_wr = time.perf_counter() - t0

        # 4. Atomic 10-stmt batch writes (50 batches = 500 inserts)
        n_bat = 50
        lat_bat = []
        t0 = time.perf_counter()
        for b in range(n_bat):
            stmts = [
                {
                    "sql": "INSERT INTO items (name, score, tag) VALUES (?, ?, ?)",
                    "params": [f"bat-{b}-{j}", float(j), "batch"],
                }
                for j in range(10)
            ]
            s0 = time.perf_counter()
            req(conn, "POST", "/v1/databases/bench/batch", {"statements": stmts})
            lat_bat.append((time.perf_counter() - s0) * 1000.0)
        dt_bat = time.perf_counter() - t0

        health = req(conn, "GET", "/health")
        conn.close()
        hits = health.get("stmt_cache_hits", 0)
        misses = health.get("stmt_cache_misses", 0)
        assert hits >= 1000, f"expected >= 1000 prepared-statement LRU cache hits, got {hits} (misses={misses})"
        print("=== bloodrow Keep-Alive Benchmark ===")
        print(f"1. Point SELECT ({n_sel} reqs):        {n_sel/dt_sel:8.1f} req/s | p50={pct(lat_sel,0.50):.2f}ms p95={pct(lat_sel,0.95):.2f}ms p99={pct(lat_sel,0.99):.2f}ms")
        print(f"2. 200-Row SELECT ({n_scan} reqs):      {n_scan/dt_scan:8.1f} req/s | p50={pct(lat_scan,0.50):.2f}ms p95={pct(lat_scan,0.95):.2f}ms p99={pct(lat_scan,0.99):.2f}ms")
        print(f"3. Single INSERT ({n_wr} reqs):       {n_wr/dt_wr:8.1f} req/s | p50={pct(lat_wr,0.50):.2f}ms p95={pct(lat_wr,0.95):.2f}ms p99={pct(lat_wr,0.99):.2f}ms")
        print(f"4. 10-Stmt Batch ({n_bat}x10 rows):     {(n_bat*10)/dt_bat:8.1f} rows/s | p50={pct(lat_bat,0.50):.2f}ms p95={pct(lat_bat,0.95):.2f}ms p99={pct(lat_bat,0.99):.2f}ms")
        print(f"5. Stmt LRU Cache:                     hits={hits} misses={misses} ({100.0 * hits / max(1, hits + misses):.1f}% hit rate)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_bench()
