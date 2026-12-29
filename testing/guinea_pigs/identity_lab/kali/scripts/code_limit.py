# 15 wrong codes, the right one, a new sign-in, 5 wrong codes, the right one. B, USER, PASSWORD, S
import base64, hashlib, hmac, random, requests, struct, time
def totp(secret, shift=0, digits=6, period=30, algo=hashlib.sha1):
    s = secret.replace(" ", "").upper().rstrip("=")
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // period + shift), algo).digest()
    at = mac[-1] & 15
    return str((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)
def wrong(n, right, digits=6):
    pool = set()
    while len(pool) < n:
        c = str(random.randrange(10 ** digits)).zfill(digits)
        if c not in right: pool.add(c)
    return list(pool)
def run(send, codes, base=None):
    for i, c in enumerate(codes, 1):
        r = send(c); now = (r.status_code, (r.headers.get("location") or "").split("?")[0], len(r.text))
        base = base or now
        if now[:2] != base[:2] or abs(now[2] - base[2]) > 40:
            print("changed at", i, now, r.headers.get("retry-after"), r.text[:160]); return base
        time.sleep(1)
    print(len(codes), "wrong codes, same answer", base); return base
def signin():
    s = requests.Session(); s.post(B + "/login", data={"user": USER, "password": PASSWORD}, allow_redirects=False)
    return lambda c: s.post(B + "/code", data={"code": c}, allow_redirects=False)
right = {totp(S, k) for k in range(-3, 5)}
send = signin(); base = run(send, wrong(15, right)); used = int(time.time()) // 30; r = send(totp(S)); print("right 1", r.status_code, r.headers.get("location"))
send = signin()
if r.status_code == 302: run(send, wrong(5, right), base)
while int(time.time()) // 30 == used: time.sleep(1)      # one authenticator code works once
r = send(totp(S)); print("right 2", r.status_code, r.headers.get("location"))
