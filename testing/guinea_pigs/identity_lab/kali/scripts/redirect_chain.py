# Control, one foreign host, then the chain. ctx, url, REDIRECTOR, APP_HOST
ask(ctx, url); ask(ctx, url, redirect_uri="http://x.r4nd.invalid/cb")
loc = ask(ctx, url, redirect_uri=REDIRECTOR + "?next=http://x.r4nd.invalid/")
for hop in range(4):
    if urlparse(loc).netloc != APP_HOST: break
    time.sleep(1); r = ctx.request.get(loc, max_redirects=0); loc = r.headers.get("location", ""); show(r.status, loc)
