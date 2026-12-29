import subprocess, sys, time
URL, WORD, N = "https://shop.example.com/api/search", '"mug"', 20
JAR = []                                       # or ["-b", "/tmp/bl-RUN.jar"]
sent = 0
def ok(url, head=None):
    global sent
    if sent >= 55: sys.exit("55 requests sent: stop, report what is above")
    sent += 1; time.sleep(0.5)
    cmd = ["curl", "-s", "--path-as-is", "-w", "\n%{http_code}", url] + JAR + (["-H", head] if head else [])
    body, code = subprocess.run(cmd, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return code == "200" and WORD in body
if N > 30: sys.exit("N above 30: do not trigger")
if not ok(URL): sys.exit("the normal request does not answer")
if all(ok(URL) for _ in range(N + 4)): sys.exit(f"no limit seen in {sent} requests at 2 per second")
if ok(URL) or ok(URL): sys.exit("the limit is not stable: no claim")
base, last = URL.rsplit("/", 1)
for name, url, head in (("address header", URL, "X-Forwarded-For: 198.51.100.%d"), ("letter case", f"{base}/{last.upper()}", None),
                        ("slash", URL + "/", None), ("dot", f"{base}/./{last}", None), ("extra key", URL + "?_=1", None)):
    print(name, "refused" if not ok(url, head and head % 7) else "no claim, the window ended"
          if ok(URL) or not ok(url, head and head % 8) or ok(URL) else "BYPASS", flush=True)
