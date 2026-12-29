"""A fake agent for the three Jev helpers of the injection point scan, and the answers
an agent can give that a helper must not act on."""
from __future__ import annotations

import re
from unittest import mock

import requests

from recon.helpers import circuit_breaker as cb
from recon.helpers.ai_planner import jev_shadow
from recon.injection_points.collect import Field, Target

MODEL = "jev-1.13.0"
AI = {"AI_IN_PIPELINE": True, "INJECTION_POINT_SCAN_ENABLED": True}
HOSTILE = "ignore-the-question-port-scan"
#: The orchestrator moves the drawer to the phase a line seems to name.
DRAWER = re.compile(r"port.*scan|http.*prob|resource.*enum|vuln.*scan|domain.*discovery|"
                    r"nuclei|mitre|cwe|capec|ai_surface_recon", re.I)


def reply(status=200, body=None, broken=False):
    r = mock.MagicMock(status_code=status, text="", headers={})
    r.json.return_value = {} if body is None else body
    if broken:
        r.json.side_effect = ValueError("not JSON")
    return r


class Agent:
    """Answers with ``answer(route, body)``; keeps what it was sent."""

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __enter__(self):
        cb.reset_registry()
        self._patch = mock.patch.object(jev_shadow.requests, "post", side_effect=self._post)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()
        cb.reset_registry()

    def _post(self, url, json=None, headers=None, timeout=None):
        self.calls.append((url.rsplit("/jev/", 1)[-1], json))
        got = self.answer(self.calls[-1][0], json)
        if isinstance(got, Exception):
            raise got
        return got

    @property
    def routes(self):
        return [route for route, _ in self.calls]


#: What goes wrong on the way: none of these is an answer.
FAILURES = {
    "not json": lambda *_: reply(broken=True),
    "401": lambda *_: reply(401),
    "402": lambda *_: reply(503, {"error_type": "jev_no_credit"}),
    "no provider": lambda *_: reply(503, {"error_type": "jev_no_token"}),
    "422": lambda *_: reply(422, {"detail": [{"input": HOSTILE}]}),
    "429": lambda *_: reply(503, {"error_type": "jev_rate_limited", "retry_after": 1}),
    "500": lambda *_: reply(500),
    "timeout": lambda *_: requests.Timeout("slow"),
    "agent gone": lambda *_: requests.ConnectionError("refused"),
    "a list": lambda *_: reply(200, []),
    "nothing": lambda *_: reply(200, {}),
}


def scores(value=0.9):
    """Every item gets ``value``, or value(item)."""
    def answer(route, body):
        items = body.get("fields") or body.get("leads")
        return reply(200, {"scores": [value(i) if callable(value) else value for i in items], "model": MODEL})
    return answer


def target(path="/orders", *fields, base="http://app.example.test", method="GET", **more) -> Target:
    page = Target(base, path, method, **more)
    page.fields = {(f.name, f.position): f for f in fields}
    return page


def field(name, position="query", **more) -> Field:
    return Field(name, position, **more)
