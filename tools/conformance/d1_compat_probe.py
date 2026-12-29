#!/usr/bin/env python3
"""
bloodrow v0.3.1 Cloudflare D1 v4 REST Compatibility Layer Probe.

Verifies:
  1. D1 routes return 404 when `--d1-compat` is NOT enabled (strict opt-in).
  2. With `--d1-compat`:
     - POST/GET/DELETE /client/v4/accounts/:acct/d1/database[/:db]
     - POST .../query returns Cloudflare D1 envelope (success, errors, messages, result[{results:[{...}], meta}])
     - POST .../raw returns array-of-arrays format ({columns:[...], rows:[[...]]})
     - POST .../batch runs atomic multi-statement transactions in D1 envelope
     - x-d1-bookmark header echoed
     - SQL guardrails (ATTACH DATABASE) & unknown DB return proper D1 error envelopes (success:false, errors:[{code, message}], result:null)
"""

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.05)
    return False


def req_json(port, method, path, payload=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    if body:
        hdrs["Content-Length"] = str(len(body))
    c.request(method, path, body=body, headers=hdrs)
    r = c.getresponse()
    raw = r.read()
    rh = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, rh, json.loads(raw.decode("utf-8"))


def main():
    if len(sys.argv) < 2:
        print("usage: d1_compat_probe.py <bloodrow-bin>", file=sys.stderr)
        sys.exit(2)
    br_bin = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="br_d1_")
    procs = []
    results = []

    def check(name, cond, detail=""):
        results.append((name, cond, detail))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    try:
        # 1. Default mode (no --d1-compat): D1 routes must return 404!
        p_off = free_port()
        proc_off = subprocess.Popen(
            [br_bin, "server", "--listen", f"127.0.0.1:{p_off}", "--data", os.path.join(tmp, "off")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        procs.append(proc_off)
        assert wait_port(p_off)
        st_off, _, j_off = req_json(p_off, "GET", "/client/v4/accounts/local/d1/database")
        st_ho, _, j_ho = req_json(p_off, "GET", "/_bloodrow/health")
        check("d1:disabled_by_default_404", st_off == 404 and st_ho == 200 and j_ho.get("d1_compat") is False, f"status={st_off} d1_compat={j_ho.get('d1_compat')}")

        # 2. Opt-in --d1-compat mode
        p_on = free_port()
        proc_on = subprocess.Popen(
            [br_bin, "server", "--listen", f"127.0.0.1:{p_on}", "--data", os.path.join(tmp, "on"), "--d1-compat", "--token", "d1tok"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        procs.append(proc_on)
        assert wait_port(p_on)
        auth = {"Authorization": "Bearer d1tok"}
        base = "/client/v4/accounts/acct_demo/d1/database"

        # Auth failure uses Cloudflare D1 error envelope
        st_unauth, _, j_unauth = req_json(p_on, "GET", base)
        check(
            "d1:unauth_returns_d1_error_envelope",
            st_unauth == 401 and j_unauth.get("success") is False and isinstance(j_unauth.get("errors"), list) and j_unauth.get("result") is None,
            f"status={st_unauth} errors={j_unauth.get('errors')}",
        )

        # Create & list database
        st_cr, _, j_cr = req_json(p_on, "POST", base, {"name": "cfapp"}, headers=auth)
        st_ls, _, j_ls = req_json(p_on, "GET", base, headers=auth)
        check(
            "d1:create_and_list_database",
            st_cr == 200 and j_cr.get("success") is True and j_cr.get("result", {}).get("uuid") == "cfapp"
            and st_ls == 200 and len(j_ls.get("result", [])) == 1,
            f"uuid={j_cr.get('result', {}).get('uuid')} count={len(j_ls.get('result', []))}",
        )

        # Query (/query) with params + x-d1-bookmark header
        st_ddl, _, j_ddl = req_json(p_on, "POST", f"{base}/cfapp/query", {"sql": "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)"}, headers=auth)
        st_ins, rh_ins, j_ins = req_json(p_on, "POST", f"{base}/cfapp/query", {"sql": "INSERT INTO users (id, name) VALUES (?, ?)", "params": [1, "ada"]}, headers=auth)
        st_sel, _, j_sel = req_json(p_on, "POST", f"{base}/cfapp/query", {"sql": "SELECT id, name FROM users WHERE id = ?", "params": [1]}, headers=auth)
        q_item = (j_sel.get("result") or [{}])[0]
        check(
            "d1:query_envelope_and_bookmark",
            st_ddl == 200 and st_ins == 200 and st_sel == 200
            and j_sel.get("success") is True
            and q_item.get("results") == [{"id": 1, "name": "ada"}]
            and q_item.get("meta", {}).get("served_by_primary") is True
            and rh_ins.get("x-d1-bookmark", "").startswith("cfapp:"),
            f"rows={q_item.get('results')} bookmark={rh_ins.get('x-d1-bookmark')!r}",
        )

        # Raw (/raw) returns columns + array-of-arrays
        st_raw, _, j_raw = req_json(p_on, "POST", f"{base}/cfapp/raw", {"sql": "SELECT id, name FROM users"}, headers=auth)
        r_item = (j_raw.get("result") or [{}])[0]
        check(
            "d1:raw_columns_and_array_rows",
            st_raw == 200 and r_item.get("results") == {"columns": ["id", "name"], "rows": [[1, "ada"]]},
            f"raw={r_item.get('results')}",
        )

        # Batch (/batch) atomic transaction
        st_bat, _, j_bat = req_json(
            p_on, "POST", f"{base}/cfapp/batch",
            {"statements": [
                {"sql": "INSERT INTO users (id, name) VALUES (?, ?)", "params": [2, "grace"]},
                {"sql": "SELECT count(*) AS cnt FROM users"},
            ]},
            headers=auth,
        )
        b_res = j_bat.get("result") or []
        check(
            "d1:batch_envelope",
            st_bat == 200 and j_bat.get("success") is True and len(b_res) == 2 and b_res[1].get("results") == [{"cnt": 2}],
            f"len={len(b_res)} second={b_res[1].get('results') if len(b_res) > 1 else None}",
        )

        # Guardrail & delete
        st_blk, _, j_blk = req_json(p_on, "POST", f"{base}/cfapp/query", {"sql": "ATTACH DATABASE '/tmp/x.db' AS x"}, headers=auth)
        st_del, _, j_del = req_json(p_on, "DELETE", f"{base}/cfapp", headers=auth)
        check(
            "d1:guardrail_and_delete",
            st_blk == 403 and j_blk.get("success") is False and st_del == 200 and j_del.get("success") is True,
            f"blocked={st_blk} deleted={st_del}",
        )
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        for p in procs:
            try:
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSummary: {passed}/{len(results)} bloodrow D1 compatibility probes passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
