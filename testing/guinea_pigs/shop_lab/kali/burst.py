import hashlib, http.cookiejar, os, re, socket, ssl, sys, time

HOST, PORT, TLS = "shop.example.com", 443, True    # from the scope block or a captured in-scope request
VERIFY   = True                                    # False only for a test host with a self-signed certificate
TOGETHER = False                                   # False: the sequence test. True: the burst
READ     = "/api/cart"                             # shows the state; read before and after
GIVES    = ""                                      # section B only: a page to open with the login each answer gave
LOG      = "/tmp/rc-RUN-coupon.log"                # one name per hypothesis: it counts what you sent
MOST, ALL = 2, 6                                   # at once, in all. Raise them only as "Burst" in the settings allows

def who(n):                                        # login n, from its cookie jar
    jar = http.cookiejar.MozillaCookieJar(f"/tmp/rc-RUN-{n}.jar")
    jar.load(ignore_discard=True, ignore_expires=True)
    return {"user-agent": "Mozilla/5.0", "content-type": "application/json",
            "cookie": "; ".join(f"{c.name}={c.value}" for c in jar)}

REQS = [("POST", "/api/cart/coupon", who(1), b'{"code":"WELCOME10"}'),
        ("POST", "/api/cart/coupon", who(2), b'{"code":"WELCOME10"}')]

AUTH = HOST if PORT == (443 if TLS else 80) else f"{HOST}:{PORT}"

def connect(alpn):
    s = socket.create_connection((HOST, PORT), 10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if not TLS: return s
    ctx = ssl.create_default_context(); ctx.set_alpn_protocols(alpn)
    if not VERIFY: ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(s, server_hostname=HOST)

def heads(m, h, b):
    return [(k.lower(), v) for k, v in h.items() if b or k.lower() != "content-type"] + \
           ([("content-length", str(len(b)))] if b or m != "GET" else [])

def read(s, end):
    s.settimeout(max(0.1, end - time.time()))
    try: return s.recv(65535)
    except OSError: return b""

def fire1(reqs):                                   # HTTP/1.1: one connection each, the last byte is held back
    socks, out = [], []
    for m, p, h, b in reqs:
        top = f"{m} {p} HTTP/1.1\r\nhost: {AUTH}\r\nconnection: close\r\n" + "".join(f"{k}: {v}\r\n" for k, v in heads(m, h, b))
        raw = top.encode() + b"\r\n" + b
        socks.append((connect(["http/1.1"]), raw[-1:])); socks[-1][0].sendall(raw[:-1])
    time.sleep(0.1)
    for s, last in socks: s.sendall(last)
    end = time.time() + 25
    for s, _ in socks:
        d = b""
        while x := read(s, end): d += x
        top, _, text = d.partition(b"\r\n\r\n")
        out.append((top.split()[1].decode() if top else "no answer", text, "; ".join(re.findall(r"(?im)^set-cookie: *([^;\r\n]+)", top.decode("latin-1")))))
    return out

def line():                                        # a new connection; returns the function that sends on it
    s = connect(["h2", "http/1.1"])
    if not TLS or s.selected_alpn_protocol() != "h2": s.close(); return fire1
    import h2.connection, h2.config, h2.events as ev
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    c.initiate_connection()
    def fire2(reqs):                               # HTTP/2: everything that was held back leaves in one packet
        def head(m, p, h, b): return [(":method", m), (":authority", AUTH), (":scheme", "https"), (":path", p)] + heads(m, h, b)
        first, ids = c.get_next_available_stream_id(), {}
        for i in sorted(range(len(reqs)), key=lambda i: not reqs[i][3]):
            ids[i] = first + 2 * len(ids); m, p, h, b = reqs[i]
            if b: c.send_headers(ids[i], head(m, p, h, b)); c.send_data(ids[i], b[:-1])
        s.sendall(c.data_to_send()); time.sleep(0.1)
        for i, (m, p, h, b) in enumerate(reqs):
            if b: c.send_data(ids[i], b[-1:], end_stream=True)
            else: c.send_headers(ids[i], head(m, p, h, b), end_stream=True)
        last = c.data_to_send(); s.sendall(last)
        if len(last) > 1300: print("over one packet: send fewer requests")
        got, left, end = {i: ["no answer", b"", ""] for i in ids.values()}, set(ids.values()), time.time() + 25
        while left and (data := read(s, end)):
            for e in c.receive_data(data):
                n = getattr(e, "stream_id", 0)
                if isinstance(e, ev.ResponseReceived): got[n][0], got[n][2] = dict(e.headers)[":status"], "; ".join(v.split(";")[0] for k, v in e.headers if k == "set-cookie")
                elif isinstance(e, ev.DataReceived): got[n][1] += e.data; c.acknowledge_received_data(e.flow_controlled_length, n)
                elif isinstance(e, (ev.StreamEnded, ev.StreamReset)): left.discard(n)
                elif isinstance(e, ev.ConnectionTerminated): left.clear()
            s.sendall(c.data_to_send())
        return [got[ids[i]] for i in range(len(reqs))]
    return fire2

def show(name, answer):                            # long tokens are cut: this output is stored
    text = re.sub(rb"[\w.-]{40,}", lambda t: b"..." + t[0][-4:], answer[1])
    print(name, answer[0], text[:200], flush=True)

sent = sum(map(int, open(LOG))) if os.path.exists(LOG) else 0
if not 2 <= len(REQS) <= min(MOST, 10): sys.exit(f"2 to {MOST} requests")
if TOGETHER and sent + len(REQS) > min(ALL, 26): sys.exit(f"{sent} of {ALL} sent: stop, not shown")
state = ("GET", READ, who(1), b"")
fire = line(); show("before", fire([state])[0])
if TOGETHER: open(LOG, "a").write(f"{len(REQS)}\n")
got = fire(REQS) if TOGETHER else [fire([r])[0] for r in REQS]
for r, a in zip(REQS, got): show(r[0] + " " + r[1], a)
for a in got if GIVES else []:                     # the short name differs when the two logins differ
    t = re.search(rb'"access_token" *: *"([^"]+)', a[1])
    k, v = ("authorization", "Bearer " + t[1].decode()) if t else ("cookie", a[2])
    show("login " + hashlib.sha256(v.encode()).hexdigest()[:6] if v else "no login", line()([("GET", GIVES, {k: v}, b"")])[0])
show("after ", line()([state])[0]); print("burst" if TOGETHER else "sequence", "over", fire.__name__)
