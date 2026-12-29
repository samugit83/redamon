# Searches how a reset token was made. TOKEN, DATE (the Date header as epoch seconds), EMAIL, UID, NAME
import base64, hashlib, itertools
def seeds(t):
    ids, clock = [EMAIL, UID, NAME], [("<epoch>", str(t)), ("<epoch_ms>", str(t * 1000))]
    yield from ((i, i) for i in ids); yield from clock
    for i, (k, c), s in itertools.product(ids, clock, ["", ":", "-", "|", "."]):
        yield i + s + k, i + s + c; yield k + s + i, c + s + i
OUT = {"plain": lambda b: b.decode(), "base64": lambda b: base64.b64encode(b).decode().rstrip("="),
       **{h: (lambda b, h=h: hashlib.new(h, b).hexdigest()) for h in ("md5", "sha1", "sha256")}}
def search(token, t, around=3):
    for dt in range(-around, around + 1):
        for name, s in seeds(t + dt):
            for out, f in OUT.items():
                if f(s.encode()) == token.rstrip("="):
                    yield dt, name, out
def php_uniqid(token, t):               # md5(uniqid()) or sha1: 3 million clock values, a few seconds
    h = {32: "md5", 40: "sha1"}.get(len(token))
    for us in range((t - 1) * 10**6, (t + 2) * 10**6) if h else ():
        s = b"%08x%05x" % divmod(us, 10**6)
        if hashlib.new(h, s).hexdigest() == token: yield s.decode()
print(list(search(TOKEN, DATE)) or list(php_uniqid(TOKEN, DATE)) or "no recipe")
