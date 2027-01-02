# The normal sign-in, once: saves the provider's session. START, USER, PASSWORD
page.goto(START); page.fill("input[name=username]", USER); page.fill("input[name=password]", PASSWORD); page.click("button"); page.wait_for_load_state()
context.storage_state(path="/tmp/fed-RUN-saml.json"); print(page.inner_text("body")[:120])
