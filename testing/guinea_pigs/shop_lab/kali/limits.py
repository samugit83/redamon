import os, subprocess, sys, time
URL, WORD, N = "https://shop.example.com/api/search", '"tea-01"', 20
JAR = []                                       # or ["-b", "/tmp/bl-RUN.jar"]
LOG = "/tmp/bl-RUN.count"
def ok(url, head=None):
    if os.path.exists(LOG) and os.path.getsize(LOG) >= 50: sys.exit("50 requests sent: stop, report what is above")
    with open(LOG, "a") as f: f.write(".")
    time.sleep(0.5)
    cmd = ["curl", "-s", "-m", "10", "--path-as-is", "-w", "\n%{http_code}", url] + JAR + (["-H", head] if head else [])
    body, code = subprocess.run(cmd, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return code == "200" and WORD in body
if N > 30: sys.exit("N above 30: do not trigger")
if not ok(URL): sys.exit("the normal request does not answer")
if all(ok(URL) for _ in range(N + 4)): sys.exit(f"no limit seen in {N + 5} requests at 2 per second")
if ok(URL) or ok(URL): sys.exit("the limit is not stable: no claim")
path, mark, query = URL.partition("?")         # the query stays as it is behind every changed path
base, last = path.rsplit("/", 1)
q = mark + query
for name, url, head in (("address header", URL, "X-Forwarded-For: 198.51.100.%d"), ("letter case", f"{base}/{last.upper()}{q}", None),
                        ("slash", f"{path}/{q}", None), ("dot", f"{base}/./{last}{q}", None), ("extra key", URL + ("&" if q else "?") + "_=1", None)):
    print(name, "refused" if not ok(url, head and head % 7) else "no claim, the window ended"
          if ok(URL) or not ok(url, head and head % 8) or ok(URL) else "BYPASS", flush=True)
