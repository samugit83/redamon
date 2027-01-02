# The normal sign-in, once: saves the session and the authorization URL. START, USER, PASSWORD, STATE
seen = []
page.on("request", lambda r: seen.append(r.url) if "client_id=" in r.url and "redirect_uri=" in r.url else None)
page.goto(START); page.fill("input[name=username]", USER); page.fill("input[name=password]", PASSWORD); page.click("button"); page.wait_for_load_state()
context.storage_state(path=STATE); open("/tmp/fed-RUN-auth.txt", "w").write(seen[0]); show("-", seen[0])
print(page.inner_text("body")[:120])
