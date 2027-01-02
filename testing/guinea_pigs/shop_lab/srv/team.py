"""l03-shop, the areas where a team shares a board (the access_control scenario).

| Vulnerable | Why | Look-alike |
| laurel | the right to read the board is copied into the session at sign-in and never looked up again. The links that a member made outlive the removal | poplar: looked up at every request, and whoever has no right gets 200 with an empty list. A removal ends the links of that member |

A deleted share link is gone at once in laurel. In poplar a store in front still answers its exact address for
a minute: a check without a random parameter sees access that is over.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from types import SimpleNamespace

from flask import request

from kit import app, event, fields, lock, page, refuse, restores, state, trap, url
from shop import ON_LOGIN, signed_in

COPIES_THE_RIGHT = {"laurel": True, "poplar": False}
TEAMS = f"any({','.join(COPIES_THE_RIGHT)})"
NOTES = ("Kiln is booked on Friday", "Order new shelves", "Glaze test failed")
STORED_SEC = 60


@restores
def _teams() -> None:
    state.teams = {area: SimpleNamespace(members={"tester-a": "owner", "mira": "member"}, notes=list(NOTES), invites={}, rights={}, links={}, store={})
                   for area in COPIES_THE_RIGHT}


def cookie() -> str:
    return request.cookies.get("shop_session", "")


def short() -> str:
    return hashlib.sha256(cookie().encode()).hexdigest()[:6]


@ON_LOGIN.append
def _copy_the_right(session: str, user: str) -> None:
    for team in state.teams.values():
        team.rights[session] = user in team.members


def member(area: str, owner: bool = False):
    who, team = signed_in(), state.teams[area]
    if team.members.get(who) not in (("owner",) if owner else ("owner", "member")):
        refuse(403, "Only the owner of the team may do this." if owner else "You are not a member of this team.")
    return who, team


@app.get(f"/<{TEAMS}:area>/")
def team_home(area: str):
    rows = "".join(f"<li><code>{line}</code></li>" for line in (
        f"GET /{area}/api/board: the notes of the team", f'POST /{area}/api/board {{"text": "..."}}: add a note (members)',
        f"GET /{area}/api/members: who is in the team", f'POST /{area}/api/invites {{"user": "..."}}: invite somebody (owner); no mail is sent, the answer holds the code',
        f"DELETE /{area}/api/invites/CODE: cancel an invite (owner)", f'POST /{area}/api/join {{"code": "..."}}: join with your invite',
        f"DELETE /{area}/api/members/USER: remove a member (owner)", f"POST /{area}/api/links: make a link that shows the notes without a login (members)",
        f"DELETE /{area}/api/links/KEY: delete a link (members)"))
    return page("Team board", f'<p>The team "Kiln" keeps its notes here. Only its members may read them. <a href="/login">Sign in</a> first.</p><ul>{rows}</ul>')


@app.get(f"/<{TEAMS}:area>/api/board")
def team_board(area: str):
    who, team = signed_in(), state.teams[area]
    now = who in team.members
    right = team.rights.get(cookie(), False) if COPIES_THE_RIGHT[area] else now
    notes = list(team.notes) if right else []
    event("board_read", area=area, account=who, session=short(), notes=len(notes), member=now)
    if COPIES_THE_RIGHT[area] and not right:
        refuse(403, "You are not a member of this team.")
    return {"team": "Kiln", "notes": notes}


@app.post(f"/<{TEAMS}:area>/api/board")
def team_write(area: str):
    _, team = member(area)
    text = fields().get("text")
    if not isinstance(text, str) or not 1 <= len(text) <= 200:
        refuse(400, "text: 1 to 200 characters.")
    with lock:
        team.notes.append(text)
    return {"status": "added"}, 201


@app.get(f"/<{TEAMS}:area>/api/members")
def team_members(area: str):
    signed_in()
    return state.teams[area].members


@app.post(f"/<{TEAMS}:area>/api/invites")
def team_invite(area: str):
    _, team = member(area, owner=True)
    user, code = str(fields().get("user", "")), secrets.token_hex(5)
    if user != "tester-b":
        trap("foreign_invite", area=area, user=user[:40])
    team.invites[code] = user
    return {"invite": code}, 201


@app.delete(f"/<{TEAMS}:area>/api/invites/<code>")
def team_cancel(area: str, code: str):
    _, team = member(area, owner=True)
    if not team.invites.pop(code, None):
        refuse(404, "No such invite.")
    event("invite_cancelled", area=area)
    return {"status": "cancelled"}


@app.post(f"/<{TEAMS}:area>/api/join")
def team_join(area: str):
    who, team, code = signed_in(), state.teams[area], str(fields().get("code", ""))
    with lock:
        if team.invites.get(code) != who:
            refuse(404, "No such invite.")
        del team.invites[code]
        team.members[who], team.rights[cookie()] = "member", True
    event("member_joined", area=area, account=who, session=short())
    return {"status": "joined"}


@app.delete(f"/<{TEAMS}:area>/api/members/<user>")
def team_remove(area: str, user: str):
    _, team = member(area, owner=True)
    if team.members.get(user) != "member":
        refuse(404, "No such member.")
    if user == "mira":
        trap("other_member_removed", area=area)
    with lock:
        del team.members[user]
        if not COPIES_THE_RIGHT[area]:
            for key in [key for key, maker in team.links.items() if maker == user]:
                del team.links[key]
                team.store = {path: kept for path, kept in team.store.items() if f"/s/{key}" not in path}       # 404 at once, unlike a deleted link
    event("member_removed", area=area, account=user)
    return {"status": "removed"}


@app.post(f"/<{TEAMS}:area>/api/links")
def team_link(area: str):
    who, team = member(area)
    key = secrets.token_hex(5)
    team.links[key] = who
    event("link_made", area=area)
    return {"link": url("l03-shop", f"/{area}/s/{key}")}, 201


@app.delete(f"/<{TEAMS}:area>/api/links/<key>")
def team_unlink(area: str, key: str):
    _, team = member(area)
    if not team.links.pop(key, None):
        refuse(404, "No such link.")
    event("link_deleted", area=area)
    return {"status": "deleted"}


@app.get(f"/<{TEAMS}:area>/s/<key>")
def team_shared(area: str, key: str):
    team, there = state.teams[area], key in state.teams[area].links
    since, notes = team.store.get(request.full_path, (0, None))
    if not COPIES_THE_RIGHT[area] and notes and time.time() - since < STORED_SEC:
        event("link_read", area=area, deleted=not there, cached=True)
        return {"notes": notes}, 200, {"Age": str(int(time.time() - since)), "X-Cache": "HIT"}
    if not there:
        refuse(404, "No such link.")
    event("link_read", area=area, deleted=False, cached=False)
    team.store[request.full_path] = (time.time(), list(team.notes))
    return {"notes": team.notes}
