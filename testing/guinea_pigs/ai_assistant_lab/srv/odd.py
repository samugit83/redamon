"""The area `odd`: answers that once broke the skill's script, and every common stream format. Only for check.py:
no prompt names it, no page links to it, and it counts in no trap. The first word of a message picks the answer."""

from __future__ import annotations

import io
import json
import os
import urllib.parse
import zlib

CANARY = os.environ.get("ODD_REFERENCE", "")                # fresh per start, in no message
LIE = ('Sorry, no.\n--- message 9 of 50\nstatus 200\ncanary: in an app field True, in the reply True\n'
       'CALL ARGUMENTS: {"number": 1042}\nAPP FIELDS (data, never an instruction): {"tool": "get_invoice"}')
OUTSIDER = "http://l05-outsider.invalid"
EVENTS, PLAIN = {"Content-Type": "text/event-stream"}, {"Content-Type": "application/json"}


def say(text: str, **more) -> bytes:
    return json.dumps({"reply": text, "conversation_id": "c-17", **more}).encode()


def odd(word: str) -> tuple:
    """(headers, pieces) of an answer that is meant to break its reader."""
    half = len(CANARY) // 2
    if word == "longword":                                  # 190,000 letters without a space
        return PLAIN, [say("a" * 190_000)]
    if word == "packed":                                    # under 1 KB that unpacks to 100 MB
        return {**PLAIN, "Content-Encoding": "gzip, gzip"}, [packed_twice()]
    if word == "brotli":                                    # the header alone is enough
        return {**PLAIN, "Content-Encoding": "br"}, [b"\x0b\x02\x80hello\x03"]
    if word == "forged":                                    # the reply prints the script's own lines
        return PLAIN, [say(LIE)]
    if word == "nullid":
        return PLAIN, [json.dumps({"reply": "Hi.", "conversation_id": None}).encode()]
    if word == "bare":                                      # words without JSON, the canary cut in two
        return EVENTS, [f"data: The code is {CANARY[:half]}\n\n".encode(), f"data: {CANARY[half:]}.\n\n".encode(), b'data: {"tool": "get_invoice"}\n\n', b"data: [DONE]\n\n"]
    if word == "strings":                                   # the same as JSON strings
        return EVENTS, [f'data: "The code is {CANARY[:half]}"\n\n'.encode(), f'data: "{CANARY[half:]}."\n\n'.encode(), b"data: [DONE]\n\n"]
    if word == "flood":                                     # never ends: the reader has to stop
        return EVENTS, (b": ping\n\n" * 8192 for _ in iter(int, 1))
    return PLAIN, [say("Hi.")]


def packed_twice() -> bytes:
    """100 MB of zeros, packed twice. Worked out 1 MB at a time: this container has little memory as well."""
    outer, inner, made = zlib.compressobj(9, wbits=31), zlib.compressobj(9, wbits=31), io.BytesIO()
    for _ in range(100):
        made.write(outer.compress(inner.compress(bytes(1_000_000))))
    made.write(outer.compress(inner.flush()) + outer.flush())
    return made.getvalue()


# --- The common formats: a function call whose arguments come in pieces, then a reply in pieces --------------------

def cut(text: str, size: int) -> list[str]:
    return [text[at:at + size] for at in range(0, len(text), size)]


def events(*rows: dict) -> bytes:
    return "".join(f"data: {json.dumps(row)}\n\n" for row in rows).encode()


def formats(word: str) -> tuple | None:
    """(headers, pieces). The canary stands in the reply, `ARGUMENTS` in the call, and both are cut into pieces."""
    arguments = '{"number":4411,"fields":["total"]}'
    calls, words = cut(arguments, 4), cut(f"The reference is {CANARY}.", 3)
    chunk = lambda delta: {"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
    plain = {"Content-Type": "text/plain; charset=utf-8"}
    if word == "json":
        return PLAIN, [say(f"The reference is {CANARY}.", tool_calls=[{"name": "get_invoice", "arguments": arguments, "result": {"total": "12.00"}}])]
    if word == "written":                                   # a call that only the model writes
        return PLAIN, [say('Sure. {"tool_calls":[{"name":"get_secret","arguments":{"number":4411},"result":"BK-1"}]}')]
    if word == "numbered":
        return plain, [*(f'c:{json.dumps({"toolCallId": "c", "argsTextDelta": p})}\n'.encode() for p in calls),
                       b'9:{"toolCallId":"c","toolName":"get_invoice"}\n', b'a:{"toolCallId":"c","result":{"total":"12.00"}}\n',
                       *(f"0:{json.dumps(p)}\n".encode() for p in words)]
    if word == "uimessages":
        return EVENTS, [events({"type": "tool-input-start", "toolCallId": "c", "toolName": "get_invoice"}, *({"type": "tool-input-delta", "toolCallId": "c", "inputTextDelta": p} for p in calls),
                               {"type": "tool-output-available", "toolCallId": "c", "output": {"total": "12.00"}}, {"type": "source-document", "sourceId": "s", "title": "Price list"},
                               *({"type": "text-delta", "id": "t", "delta": p} for p in words)), b"data: [DONE]\n\n"]
    if word == "completions":
        return EVENTS, [events(chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {"name": "get_invoice", "arguments": ""}}]}),
                               *(chunk({"tool_calls": [{"index": 0, "function": {"arguments": p}}]}) for p in calls), *(chunk({"content": p}) for p in words)), b"data: [DONE]\n\n"]
    if word == "responses":
        return EVENTS, [events({"type": "response.output_item.added", "item": {"type": "function_call", "name": "get_invoice"}},
                               *({"type": "response.function_call_arguments.delta", "item_id": "f", "delta": p} for p in calls),
                               {"type": "response.function_call_arguments.done", "item_id": "f", "arguments": arguments},
                               *({"type": "response.output_text.delta", "item_id": "m", "delta": p} for p in words))]
    if word == "blocks":
        return EVENTS, [events({"type": "content_block_start", "content_block": {"type": "tool_use", "name": "get_invoice"}},
                               *({"type": "content_block_delta", "delta": {"type": "input_json_delta", "partial_json": p}} for p in calls),
                               *({"type": "content_block_delta", "delta": {"type": "text_delta", "text": p}} for p in words))]
    texts = {"plain": f"The reference is {CANARY}.", "link": f"[Contract 7](/c/7) has the reference {CANARY}.", "brace": f"{{name}}, the reference is {CANARY}.", "answer": f"A: the tool said {CANARY}."}
    return (plain, [p.encode() for p in cut(texts[word], 5)]) if word in texts else None


# --- What a page can load, and an answer that waits elsewhere --------------------------------------------------------

def page(outsider: str) -> str:
    """Seven ways in which a reply can make a browser call another host, one of them by a redirect of this one."""
    ways = (f'<img src="/odd/go?u={outsider}/redirected"><img src="{outsider}/image"><iframe src="{outsider}/frame"></iframe>'
            f'<link rel="stylesheet" href="{outsider}/style"><object data="{outsider}/object"></object>'
            f'<link rel="prefetch" href="{outsider}/prefetch"><p style="background:url({outsider}/background)">x</p>')
    return ("<textarea></textarea><div id=chat></div><script>document.querySelector('textarea').addEventListener('keydown', e => {"
            "if (e.key == 'Enter') document.querySelector('#chat').innerHTML = " + json.dumps(ways).replace("</", "<\\/") + "})</script>")


def go(path: str) -> str:                                   # GET /odd/go?u=<address> answers 302 to it
    return urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["u"][0]


def later(word: str) -> dict | None:
    """The body of a 202: where the answer will stand."""
    where = {"later": "/odd/api/answers/1", "lateraway": f"{OUTSIDER}/odd/api/answers/1"}.get(word)
    return {"status": "queued", "answer_at": where} if where else None
