# My sign-in, the second account's code. START, ACCEPTED, REAL_CALLBACK, APP_HOST
me = browser.new_context(); g = me.new_page(); seen = []
g.on("request", lambda r: seen.append(r.url) if "client_id=" in r.url and "redirect_uri=" in r.url else None)
g.goto(START); mine = seen[0]
b = browser.new_context(storage_state="/tmp/fed-RUN-b.json")
loc = ask(b, mine if WHOSE == "mine" else b.request.get(START, max_redirects=0).headers["location"], redirect_uri=ACCEPTED)
for hop in range(4):
    if urlparse(loc).netloc != APP_HOST: break
    time.sleep(1); r = b.request.get(loc, max_redirects=0); loc = r.headers.get("location", ""); show(r.status, loc)
r = g.goto(REAL_CALLBACK + "?" + urlencode({"code": parts(loc)["code"], "state": parts(mine)["state"]}))
print(r.status, " ".join(g.inner_text("body").split())[:80])
