import requests, time
B, s = "https://shop.example.com", requests.Session()
# sign in here with s.post(...) when the cart needs an account
def line(price):
    time.sleep(1)
    return s.post(B + "/api/cart/items", json={"sku": "mug", "qty": 1, "price": price}).status_code
def last():                                   # the last number before the order
    time.sleep(1)
    return s.get(B + "/api/checkout/preview").text[:300]
print("honest", line(20.00), last())
try:
    for v in (0.10, 0.20):
        print(v, line(v), last())
finally:
    print("put back", line(20.00), last())
