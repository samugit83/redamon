# A token of another client. The baseline's PKCE challenge must go: nobody holds its verifier. ctx, url, OTHER_CLIENT, ITS_REDIRECT_URI, TOKEN_ENDPOINT
c = parts(ask(ctx, url, client_id=OTHER_CLIENT, redirect_uri=ITS_REDIRECT_URI, code_challenge=None, code_challenge_method=None))["code"]
time.sleep(1); t = ctx.request.post(TOKEN_ENDPOINT, form={"grant_type": "authorization_code", "client_id": OTHER_CLIENT, "code": c, "redirect_uri": ITS_REDIRECT_URI}).json()
for k in ("id_token", "access_token"):
    if t.get(k): open("/tmp/fed-RUN-" + k, "w").write(t[k]); print(k, mask(t[k]))
if "error" in t: print(t)
