import requests, time
B, s = "https://shop.example.com", requests.Session()
WORD = "total"                                # the word beside the number on that page
def send(method, path, **body):               # never follows a redirect: it can lead out of the scope
    time.sleep(1)
    return s.request(method, B + path, timeout=20, allow_redirects=False, **body)
# send("POST", "/login", data={"username": "NAME", "password": "PASSWORD"})    # when the cart needs an account
def line(price):
    return send("POST", "/basket/lines", json={"product": "tea-01", "count": 1, "unit_price": price}).status_code
def last():                                   # the last number before the order
    r = send("GET", "/basket/summary")
    at = max(r.text.lower().rfind(WORD.lower()) - 60, 0)
    return r.status_code, r.text[at:at + 220]
print("honest", line(20.00), last())
try:
    for v in (0.10, 0.20):
        print(v, line(v), last())
finally:
    print("put back", line(20.00), last())
