# Who receives the code of the callback page, and is it still unused? ctx, START, OWN_HOSTS
out = []; g = ctx.new_page(); g.on("request", lambda r: out.append(r)); g.goto(START); g.wait_for_load_state("networkidle")
code = parts(g.url)["code"]
for r in out:
    if urlparse(r.url).netloc in OWN_HOSTS: continue
    h = r.all_headers(); hit = [k for k, v in {"url": r.url, "referer": h.get("referer", ""), "body": r.post_data or ""}.items() if code in v]
    print(urlparse(r.url).netloc, "CODE in " + str(hit) if hit else "no code", mask(code))
g.click("button"); g.wait_for_load_state(); print("the leaked code was still unused:", " ".join(g.inner_text("body").split())[:80])
