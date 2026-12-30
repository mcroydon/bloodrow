#!/usr/bin/env python3
"""
bloodrow v0.3.0 OpenTelemetry (W3C traceparent + OTLP/HTTP JSON) & Peer mTLS 1.3 Probe.

Verifies:
  1. W3C traceparent extraction, child traceparent response header, and OTLP/HTTP JSON
     span export (db.system=sqlite, matching traceId & parentSpanId).
  2. Real Blood-to-Blood Peer mTLS 1.3 (--peer-ca / --peer-cert / --peer-key):
     - Node 0 enforces TLS 1.3 + MTLS1/AUTH1 mutual X.509 CA authentication.
     - Node 1 forwards HRW primary SQL writes to Node 0 over pure-Blood Peer mTLS 1.3
       (verified via X-Bloodrow-Forwarded header + persisted row on Node 0).
     - Rogue client presenting an untrusted-CA certificate is rejected at AUTH1.
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=6.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.05)
    return False


def find_openssl():
    for cand in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


OPENSSL_BIN = find_openssl()


def run_ssl(args):
    p = subprocess.run([OPENSSL_BIN] + args, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{OPENSSL_BIN} {' '.join(args)} failed: {p.stderr}")


def ed25519_sign_pem(key_pem_path, msg: bytes) -> bytes:
    """Sign msg with an RFC 8410 Ed25519 PKCS#8 PEM key (pure Python RFC 8032, portable across LibreSSL/OpenSSL)."""
    with open(key_pem_path, "r") as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("-----")]
    der = base64.b64decode("".join(lines))
    seed = der[-32:]
    p = 2**255 - 19
    l = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, p - 2, p) % p

    def pt_add(P, Q):
        x1, y1, z1, t1 = P
        x2, y2, z2, t2 = Q
        A = ((y1 - x1) * (y2 - x2)) % p
        B = ((y1 + x1) * (y2 + x2)) % p
        C = (2 * d * t1 * t2) % p
        D = (2 * z1 * z2) % p
        E, F, G, H = (B - A) % p, (D - C) % p, (D + C) % p, (B + A) % p
        return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)

    def pt_mul(s, P):
        R = (0, 1, 1, 0)
        while s > 0:
            if s & 1:
                R = pt_add(R, P)
            P = pt_add(P, P)
            s >>= 1
        return R

    def pt_enc(P):
        x, y, z, _ = P
        zi = pow(z, p - 2, p)
        x, y = (x * zi) % p, (y * zi) % p
        b = bytearray(y.to_bytes(32, "little"))
        b[31] |= (x & 1) << 7
        return bytes(b)

    Gy = (4 * pow(5, p - 2, p)) % p
    Gx2 = ((Gy * Gy - 1) * pow(d * Gy * Gy + 1, p - 2, p)) % p
    Gx = pow(Gx2, (p + 3) // 8, p)
    if (Gx * Gx - Gx2) % p != 0:
        Gx = (Gx * pow(2, (p - 1) // 4, p)) % p
    if Gx & 1:
        Gx = p - Gx
    B_pt = (Gx, Gy, 1, (Gx * Gy) % p)

    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] = (a[31] & 127) | 64
    a_int = int.from_bytes(a, "little")
    A_enc = pt_enc(pt_mul(a_int, B_pt))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % l
    R_enc = pt_enc(pt_mul(r, B_pt))
    k = int.from_bytes(hashlib.sha512(R_enc + A_enc + msg).digest(), "little") % l
    S = (r + k * a_int) % l
    return R_enc + S.to_bytes(32, "little")


def make_ca_and_certs(d, prefix="ca"):
    ca_key = os.path.join(d, f"{prefix}.key")
    ca_crt = os.path.join(d, f"{prefix}.crt")
    ca_cfg = os.path.join(d, f"{prefix}.cnf")
    with open(ca_cfg, "w") as f:
        f.write(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
            f"[dn]\nCN={prefix}\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
        )
    run_ssl(["genpkey", "-algorithm", "ED25519", "-out", ca_key])
    run_ssl(["req", "-x509", "-new", "-key", ca_key, "-days", "2", "-config", ca_cfg, "-out", ca_crt])

    def issue(name):
        key = os.path.join(d, f"{name}.key")
        csr = os.path.join(d, f"{name}.csr")
        crt = os.path.join(d, f"{name}.crt")
        ext = os.path.join(d, f"{name}.ext")
        with open(ext, "w") as f:
            f.write(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature\n"
                "extendedKeyUsage=serverAuth,clientAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n"
                "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
            )
        run_ssl(["genpkey", "-algorithm", "ED25519", "-out", key])
        run_ssl(["req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr])
        run_ssl(["x509", "-req", "-days", "2", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-extfile", ext, "-out", crt])
        return crt, key

    return ca_crt, issue


def http_json(port, method, path, payload=None, headers=None):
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
    try:
        j = json.loads(raw.decode("utf-8"))
    except Exception:
        j = {"raw": raw.decode("utf-8", "replace")}
    return r.status, rh, j


def mtls_http_json(port, ca_crt, client_crt, client_key, method, path, payload=None):
    ctx = ssl.create_default_context(cafile=ca_crt)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with open(client_crt, "r") as f:
        leaf_der = ssl.PEM_cert_to_DER_cert(f.read())
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=4.0)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname="localhost")
    tls_sock.settimeout(4.0)
    try:
        # Read MTLS1 <nonce>\n
        buf = b""
        while b"\n" not in buf:
            chunk = tls_sock.recv(512)
            if not chunk:
                return 0, {}, {}
            buf += chunk
        line, rest = buf.split(b"\n", 1)
        if not line.startswith(b"MTLS1 "):
            return 0, {}, {}
        nonce_hex = line[6:].decode("ascii").strip()
        transcript = f"blood-mtls-v1:{nonce_hex}".encode("ascii")
        sig = ed25519_sign_pem(client_key, transcript)
        hdr = f"AUTH1 {len(leaf_der)} {len(sig)}\n".encode("ascii")
        tls_sock.sendall(hdr + leaf_der + sig)

        # Wait for OK\n
        while b"\n" not in rest:
            chunk = tls_sock.recv(512)
            if not chunk:
                return 0, {}, {}
            rest += chunk
        ok_line, rest = rest.split(b"\n", 1)
        if ok_line.strip() != b"OK":
            return 0, {}, {}

        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        tls_sock.sendall(req)

        resp_data = rest
        while True:
            try:
                chunk = tls_sock.recv(8192)
            except (ssl.SSLError, OSError):
                break
            if not chunk:
                break
            resp_data += chunk
        if b"\r\n\r\n" not in resp_data:
            return 0, {}, {}
        hpart, bpart = resp_data.split(b"\r\n\r\n", 1)
        lines = hpart.decode("ascii", "replace").split("\r\n")
        status = int(lines[0].split(" ")[1])
        rh = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                rh[k.strip().lower()] = v.strip()
        try:
            j = json.loads(bpart.decode("utf-8"))
        except Exception:
            j = {"raw": bpart.decode("utf-8", "replace")}
        return status, rh, j
    finally:
        tls_sock.close()


def main():
    if len(sys.argv) < 2:
        print("usage: mtls_otel_probe.py <bloodrow-bin>", file=sys.stderr)
        sys.exit(2)
    br_bin = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="br_mtls_otel_")
    procs = []
    results = []

    def check(name, cond, detail=""):
        results.append((name, cond, detail))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    collected = []

    class OtlpHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            b = self.rfile.read(ln)
            if self.path == "/v1/traces":
                collected.append(json.loads(b.decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    col_port = free_port()
    col_srv = http.server.ThreadingHTTPServer(("127.0.0.1", col_port), OtlpHandler)
    threading.Thread(target=col_srv.serve_forever, daemon=True).start()

    try:
        ca_crt, issue = make_ca_and_certs(tmp, "cluster-ca")
        node0_crt, node0_key = issue("node0")
        node1_crt, node1_key = issue("node1")
        _, rogue_issue = make_ca_and_certs(tmp, "rogue-ca")
        rogue_crt, rogue_key = rogue_issue("rogue")

        p0 = free_port()
        p1 = free_port()
        n0_addr = f"127.0.0.1:{p0}"
        n1_addr = f"127.0.0.1:{p1}"
        nodes_csv = f"{n0_addr},{n1_addr}"

        env = os.environ.copy()
        env["OTEL_EXPORTER_OTLP_ENDPOINT"] = f"http://127.0.0.1:{col_port}/v1/traces"
        env["OTEL_SERVICE_NAME"] = "bloodrow-mtls-probe"

        # Node 0: TLS 1.3 + Peer mTLS 1.3 enforced on its listener!
        proc0 = subprocess.Popen(
            [
                br_bin, "server",
                "--listen", n0_addr,
                "--advertise", n0_addr,
                "--nodes", nodes_csv,
                "--data", os.path.join(tmp, "d0"),
                "--name", "br0",
                "--tls-cert", node0_crt,
                "--tls-key", node0_key,
                "--peer-ca", ca_crt,
                "--peer-cert", node0_crt,
                "--peer-key", node0_key,
                "--peer-sni", "localhost",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(proc0)

        # Node 1: HTTP client listener + Peer mTLS 1.3 client credentials for forwarding to Node 0 + OTEL!
        proc1 = subprocess.Popen(
            [
                br_bin, "server",
                "--listen", n1_addr,
                "--advertise", n1_addr,
                "--nodes", nodes_csv,
                "--data", os.path.join(tmp, "d1"),
                "--name", "br1",
                "--peer-ca", ca_crt,
                "--peer-cert", node1_crt,
                "--peer-key", node1_key,
                "--peer-sni", "localhost",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(proc1)

        assert wait_port(p0), "node0 did not bind"
        assert wait_port(p1), "node1 did not bind"

        # 1. Verify trusted Peer mTLS 1.3 client succeeds directly on Node 0
        st_h, _, j_h = mtls_http_json(p0, ca_crt, node1_crt, node1_key, "GET", "/_bloodrow/health")
        check("mtls:trusted_peer_health_ok", st_h == 200 and j_h.get("ok") is True, f"status={st_h} node={j_h.get('node')}")

        # 2. Verify rogue untrusted-CA client is rejected at AUTH1 on Node 0!
        st_rogue, _, _ = mtls_http_json(p0, ca_crt, rogue_crt, rogue_key, "GET", "/_bloodrow/health")
        check("mtls:untrusted_rogue_cert_rejected", st_rogue == 0, f"rogue_status={st_rogue}")

        # 3. Find a database name whose HRW primary is Node 0, create it on Node 0 (via mTLS) & Node 1,
        #    then send a write to Node 1 and verify Node 1 forwards it to Node 0 over Pure-Blood Peer mTLS 1.3!
        trace_id = "fedcba9876543210fedcba9876543210"
        parent_id = "1122334455667788"
        in_tp = f"00-{trace_id}-{parent_id}-01"

        chosen_db = None
        fwd_hdr = ""
        for idx in range(1, 25):
            cand = f"mtlsdb{idx}"
            mtls_http_json(p0, ca_crt, node1_crt, node1_key, "POST", "/v1/databases", {"name": cand})
            http_json(p1, "POST", "/v1/databases", {"name": cand})
            st_c, rh_c, j_c = http_json(
                p1, "POST", f"/v1/databases/{cand}/query",
                {"sql": "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)"},
                headers={"traceparent": in_tp},
            )
            if st_c == 200 and rh_c.get("x-bloodrow-forwarded", "") == n0_addr:
                chosen_db = cand
                fwd_hdr = rh_c.get("x-bloodrow-forwarded", "")
                resp_tp = rh_c.get("traceparent", "")
                break

        check(
            "mtls:blood_to_blood_hrw_write_forwarded_over_mtls",
            chosen_db is not None and fwd_hdr == n0_addr,
            f"db={chosen_db} forwarded_to={fwd_hdr!r}",
        )

        # Insert via Node 1 (forwarded over Peer mTLS 1.3 to Node 0), then read directly from Node 0!
        if chosen_db is not None:
            st_ins, rh_ins, _ = http_json(
                p1, "POST", f"/v1/databases/{chosen_db}/query",
                {"sql": "INSERT INTO items (id, label) VALUES (?, ?)", "params": [42, "mtls-verified"]},
                headers={"traceparent": in_tp},
            )
            st_sel, _, j_sel = mtls_http_json(
                p0, ca_crt, node1_crt, node1_key,
                "POST", f"/v1/databases/{chosen_db}/query",
                {"sql": "SELECT label FROM items WHERE id = ?", "params": [42]},
            )
            rows = j_sel.get("rows", [])
            got_label = rows[0].get("label") if rows else None
            check(
                "mtls:forwarded_write_committed_on_primary",
                st_ins == 200 and rh_ins.get("x-bloodrow-forwarded") == n0_addr and st_sel == 200 and got_label == "mtls-verified",
                f"ins={st_ins} sel={st_sel} label={got_label!r}",
            )
        else:
            resp_tp = ""
            check("mtls:forwarded_write_committed_on_primary", False, "no HRW db selected")

        # 4. Verify OTEL W3C traceparent echoed AND OTLP/HTTP JSON spans exported with db.system=sqlite!
        got_span = None
        t0 = time.monotonic()
        while time.monotonic() - t0 < 4.5:
            for batch in list(collected):
                for rs in batch.get("resourceSpans", []):
                    for ss in rs.get("scopeSpans", []):
                        for sp in ss.get("spans", []):
                            if sp.get("traceId", "").lower() == trace_id:
                                got_span = sp
                                break
            if got_span is not None:
                break
            time.sleep(0.1)

        attrs = {a.get("key"): a.get("value", {}).get("stringValue") for a in (got_span.get("attributes", []) if got_span else [])}
        check(
            "otel:w3c_traceparent_and_otlp_sqlite_span",
            got_span is not None and resp_tp.startswith(f"00-{trace_id}-") and attrs.get("db.system") == "sqlite",
            f"resp_tp={resp_tp!r} db.system={attrs.get('db.system')!r} batches={len(collected)}",
        )

        # 5. Verify HTTP/2 (`h2c` prior-knowledge) SQL query & AWS-LC health on Node 1
        r_h2_hlth = subprocess.run(
            ["curl", "-sS", "-i", "--http2-prior-knowledge", f"http://127.0.0.1:{p1}/_bloodrow/health"],
            capture_output=True, text=True, timeout=5,
        )
        r_h2_q = subprocess.run(
            [
                "curl", "-sS", "-i", "--http2-prior-knowledge", "-X", "POST",
                "-H", "Content-Type: application/json",
                "--data", json.dumps({"sql": "SELECT 40 + 2 AS answer"}),
                f"http://127.0.0.1:{p1}/v1/databases/{chosen_db}/query",
            ],
            capture_output=True, text=True, timeout=5,
        )
        check(
            "h2c:sql_query_and_awslc_health",
            ("HTTP/2 200" in r_h2_hlth.stdout) and ('"http2":true' in r_h2_hlth.stdout) and ('"crypto_backend":"blood-crypto-awslc"' in r_h2_hlth.stdout) and ("HTTP/2 200" in r_h2_q.stdout) and ("42" in r_h2_q.stdout),
            f"health_h2={'HTTP/2 200' in r_h2_hlth.stdout} query_h2={'HTTP/2 200' in r_h2_q.stdout}",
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
        col_srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSummary: {passed}/{len(results)} bloodrow v0.3.0 Peer mTLS 1.3 + OTEL probes passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
