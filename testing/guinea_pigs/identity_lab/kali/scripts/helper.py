# In front of every browser script of the sign-ins through the identity provider.
import hashlib, re, time
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
LIVE = {"code", "access_token", "id_token", "token", "refresh_token"}
mask = lambda v: hashlib.sha256(v.encode()).hexdigest()[:8] + "/" + str(len(v))
def parts(u):
    p = urlparse(u); return dict(parse_qsl(p.query)) | dict(parse_qsl(p.fragment))
def show(status, u):
    p = urlparse(u); print(status, p.netloc or "-", p.path, {k: mask(v) if k in LIVE else v[:60] for k, v in parts(u).items()})
def ask(ctx, url, **change):            # sends one authorization request, never follows it; None removes a parameter
    p = urlparse(url); q = dict(parse_qsl(p.query)) | change
    time.sleep(1)
    r = ctx.request.get(urlunparse(p._replace(query=urlencode({k: v for k, v in q.items() if v is not None}))), max_redirects=0)
    loc = r.headers.get("location", ""); show(r.status, loc)
    if not loc: print("  page:", " ".join(re.sub(r"<script.*?</script>|<[^>]+>", " ", r.text(), flags=re.S).split())[:120])
    return loc
