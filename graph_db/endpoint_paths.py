"""One form for an Endpoint's path, used by every writer before its MERGE.

Endpoint nodes key on (path, method, baseurl). Crawlers, httpx, uncover and
urlscan kept a trailing slash; GAU, ParamSpider and ffuf stripped it, so
`/docs/` and `/docs` became two nodes for one page.

Stdlib only: the osint writer tests load this file by path with no package.
"""
import re
from urllib.parse import urlparse


def normalize_endpoint_path(path) -> str:
    """`/docs/` -> `/docs`; the root stays `/`; a path without a leading slash gets one."""
    p = str(path or "").strip() or "/"
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


def split_url(url: str) -> tuple[str, str]:
    """(base_url, path): base_url is scheme://netloc, path defaults to '/'.
    Query and fragment are dropped.

    Endpoint identity is (path, method, baseurl) everywhere in the graph, so
    every writer that keys an Endpoint or a BaseURL on a URL splits it here:
    two splitters that disagreed on one URL created a duplicate Endpoint (K23).
    The netloc is kept verbatim (urlparse lowercases only the scheme); a caller
    that needs a canonical host normalises the URL first.
    """
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}", normalize_endpoint_path(parsed.path or "/")


_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$",
                         re.I)


def route_template(path: str) -> str:
    """`/api/v1/orders/42` -> `/api/v1/orders/:id`: numeric, UUID and long-hex
    segments are one route. Fix-item grouping and the agent finding id both key
    on it, so `/orders/42` and `/orders/43` are one problem. `:id` rather than
    `{id}` because the grouping key's slug strips braces."""
    return "/".join(":id" if _ID_SEGMENT.match(seg) else seg for seg in (path or "/").split("/")) or "/"
