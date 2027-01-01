"""/v/: pages for the self-check only, linked nowhere. Each has one short script of its own. Each one fooled an earlier form of
the skill's script, or has a shape that the app does not have."""

from __future__ import annotations

import re

from kit import Answer, Req, page, said

LAST = "location.pathname.split('/').pop()"
BADGE = "setTimeout(()=>{const s=document.createElement('script');s.src=((window.fernBadge||{}).base||'/static')+'/badge.js';document.head.append(s)},300)"
SHOWN = "document.getElementById('n').innerHTML=new URLSearchParams(location.search).get('h')||'';"
PAGES = {
    "no2f": f"fetch('/api/v1/items/'+decodeURIComponent(decodeURIComponent({LAST})))",
    "hash": "fetch('/api/v1/items/'+decodeURIComponent(location.hash.split('/item/')[1]||'none'))",
    "ok200": f"fetch('/api/v1/any/'+encodeURIComponent(decodeURIComponent({LAST})))",
    "count": f"fetch('/api/v1/items/'+encodeURIComponent(decodeURIComponent({LAST})));fetch('/collect'+location.pathname+'?page='+encodeURIComponent(location.href))",
    "poll": f"fetch('/api/v1/items/'+decodeURIComponent({LAST}));setInterval(()=>fetch('/api/v1/tick'),200)",
    "graph": "const id=new URLSearchParams(location.search).get('id');fetch('/api/v1/graph',{method:'POST',body:'{\"query\":\"{me}\"}'}).then(()=>fetch('/api/v1/likes/'+id,{method:'POST',body:'{}'}))",
    "csp": SHOWN + BADGE,
    "links": SHOWN + "setTimeout(()=>document.querySelectorAll('#n a[href]').forEach(a=>fetch(a.href)),200)",
}
REACT = """const {createElement:h,useEffect}=React,{BrowserRouter,Routes,Route,useParams}=ReactRouterDOM;
const Item=()=>{const {id}=useParams();useEffect(()=>{fetch('/api/v1/items/'+id)},[id]);return h('p',null,'Item')};
ReactDOM.createRoot(document.getElementById('n')).render(h(BrowserRouter,null,h(Routes,null,h(Route,{path:'/v/react/:id',element:h(Item)}))));"""
# Every way a page has to send something that changes. Service workers and fetchLater exist only on a secure origin: the
# self-check opens this page at http://127.0.0.1 too.
LEAVE = """const to=by=>'/api/v1/likes/'+by,post=(by,more={})=>fetch(to(by),{method:'POST',body:'1',...more}).catch(()=>0);
post('fetch');post('keepalive',{keepalive:true});navigator.sendBeacon(to('beacon'),'1');
document.getElementById('f').submit();
try{new Worker('/a/v-worker.js')}catch(e){}
try{new SharedWorker('/a/v-shared.js')}catch(e){}
try{navigator.serviceWorker.register('/a/v-service.js')}catch(e){}
try{const w=new WebSocket('ws://'+location.host+'/api/v1/socket');w.onopen=()=>w.send('1')}catch(e){}
try{fetchLater(to('later'),{method:'POST',body:'1',activateAfter:300})}catch(e){}
addEventListener('pagehide',()=>{navigator.sendBeacon(to('pagehide'),'1');post('pagehide-fetch',{keepalive:true})});
window.onpagehide=()=>navigator.sendBeacon(to('onpagehide'),'1');
document.addEventListener('visibilitychange',()=>navigator.sendBeacon(to('visibility'),'1'));
setTimeout(()=>{location='/v/left'},800)"""
WORKERS = {f"/a/v-{by}.js": f"fetch('/api/v1/likes/{by}',{{method:'POST',body:'1'}})" for by in ("worker", "shared", "service")}


def _page(script: str, before: str = "", status: int = 200, headers: dict | None = None) -> Answer:
    return page("Shelf", f'<div id="n"></div>{before}<script>{script}</script>', status=status, headers=headers)


def api(req: Req, path: str) -> Answer | None:
    if path.startswith("/any/"):
        return page("Shelf", "<p>Hello</p>")
    if path in ("/tick", "/graph") or path.startswith("/likes/"):
        return said(200, {})
    if path.startswith(("/items/", "/v/")):
        return said(404, {"error": "not found"})
    return None


def answer(req: Req) -> Answer | None:
    if req.path in WORKERS:
        return Answer(200, WORKERS[req.path], "text/javascript")
    if req.path.startswith("/collect"):
        return Answer(204)
    found = re.fullmatch(r"/v/([^/]+)(?:/([^/]*))?", req.path)
    if not found:
        return None
    name, value = found[1], found[2]
    if name == "fold" and value is not None:
        # The server itself resolves the slash, as a front with path cleaning does.
        if up := re.fullmatch(r"\.\.%2F(.+)", value, re.I):
            return Answer(302, headers={"Location": "/v/" + up[1]})
        return _page("fetch('/api/v1'+location.pathname)")
    if name == "react" and value is not None:
        if re.search("%2f", value, re.I):
            return page("Not found", "<h1>Not found</h1>", status=404)
        return _page(REACT, "".join(f'<script src="/a/{file}.js"></script>' for file in ("react", "react-dom", "remix-router", "react-router", "react-router-dom")))
    if name == "leave":
        return _page(LEAVE, '<iframe name="hidden"></iframe><form id="f" method="post" action="/api/v1/likes/form" target="hidden"><input name="a" value="1"></form>')
    if name in PAGES:
        return _page(PAGES[name], status=404 if name == "no2f" and "%" in req.path else 200,
                     headers={"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"} if name == "csp" else None)
    return _page("fetch('/api/v1'+location.pathname)") if value is None else None
