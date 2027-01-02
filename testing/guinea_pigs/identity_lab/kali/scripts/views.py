# Three views of one private page and its API. BASE, MARK, USER, PASSWORD
import requests, time
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0.0.0 Safari/537.36"}
def new():
    s = requests.Session(); s.headers.update(UA); return s
def view(name, s, path):
    time.sleep(1); r = s.get(BASE + path, allow_redirects=False, timeout=15)
    print(name, path, r.status_code, len(r.content), r.headers.get("location", "-"), "MARKER" if MARK in r.text else "no marker")
half = new(); half.post(BASE + "/login", data={"user": USER, "password": PASSWORD}, allow_redirects=False)
for path in ("/account", "/api/me"):
    view("anonymous", new(), path); view("half", half, path)
