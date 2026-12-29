# My own unused callback, opened twice in browsers that never started a sign-in. ctx, url
cb = ask(ctx, url)
for n in (1, 2):
    time.sleep(1); c = browser.new_context(); g = c.new_page(); r = g.goto(cb); print("fresh browser", n, r.status, " ".join(g.inner_text("body").split())[:80]); c.close()
