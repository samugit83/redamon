"""Handling rules the access_control and path_traversal skills carry on every project.

The RoE's data-handling line ("do NOT display any sensitive data") told the model
what not to do but never how to prove a finding without doing it, and with the
route exposure module off a live session printed an export's e-mails, a `.env`
password, a `.git` blob's token and a session cookie, and requested `/logout`
and `/account/reset` in the informational phase. These parts are the recipe.

Each skill gets its own constants, worded for what it reads and writes: the part
registry keys an override on one constant per part.
"""


def _values(carriers: str, pattern: str) -> str:
    return f"""
## KEEP VALUES OUT OF THIS CONVERSATION

A tool result reaches the model and stays in the session's transcript, so a secret or a
person's data that a tool prints is a copy the engagement did not agree to (the RoE's
data handling above). Prove with derived facts instead:

- A response that may carry secrets or personal data ({carriers}) goes to a kali file:
  execute_curl with `-s -o /tmp/<name>.body -w '%{{http_code}} %{{size_download}} %{{content_type}}'`.
- ONE execute_code script reads it and prints only derived facts: status, size, key
  names, counts, which pattern matched ({pattern}), and 8-character SHA-256 prefixes to
  compare two responses. Never a value, record, password, token or cookie. It deletes
  the file when done.
- A secret you must USE (a recovered password, an API key) stays in its file: the next
  request reads it from there (`-H @/tmp/<name>.hdr`, or execute_code), never from this
  conversation.
- Never print a credential header. With `use_session=true`, or any request carrying a
  Cookie, Authorization or API-key header, `-v`, `-i`, `--trace`, `-D -` and `-o -` are
  FORBIDDEN, and so is echoing a `Set-Cookie`.
- Evidence, chain findings and the final answer carry the same derived facts only.
"""


_READ_ONLY = """
## REQUESTS THAT CHANGE STATE

- In every phase, never request a route that ends or changes a session or an account,
  whatever its method: logout / signout, password or account reset, account deletion
  or deactivation, unsubscribe, cancel. One such request can log out the session you
  test with or change a real user's account. Before any discovery fuzz, filter those
  words out of the wordlist first:
  `grep -viE 'logout|sign-?out|reset|delete|remove|deactivate|unsubscribe|cancel'`.
- Informational phase: read-only. GET, HEAD and OPTIONS only."""


ACCESS_CONTROL_SAFE_VALUES = _values(
    "an export, a profile, another user's object, a token endpoint, a config file",
    "an `email` key present, 12 records, a `password_hash` field")

PATH_TRAVERSAL_SAFE_VALUES = _values(
    "a file read through the traversal, a config or `.env` file, a `.git` object, a backup",
    "`root:x:0:0` present, 7 `KEY=` lines, zip magic")

ACCESS_CONTROL_SAFE_STATE = _READ_ONLY + """
- Exploitation phase: a write (create, update, delete) targets an object you created
  with a test account, or one the engagement names as a test object; never another
  user's real account or data, and never a logout of the session you test with.
  Reading another user's object already proves an IDOR: changing it adds no proof.
"""

PATH_TRAVERSAL_SAFE_STATE = _READ_ONLY + """
- Exploitation phase: a write (an upload, an archive extraction, a log-poisoning
  request) uses a file name of your own and never overwrites or deletes an existing
  file; never a logout of the session you test with. Reading a file already proves the
  traversal: writing one is a separate step the skill's own rules gate.
"""

ORM_NOSQL_SAFE_VALUES = _values(
    "a search result, a profile, a login answer, an error that prints a field",
    "3 rows against 0, a session cookie was set, an `email` key present")

ORM_NOSQL_SAFE_STATE = _READ_ONLY + """ A POST that only
  reads waits for the exploitation phase too (action="transition_phase"): a JSON search, a
  GraphQL query, a login try.
- Never send an operator that is always true (`$ne`, `$gt`, an empty `startsWith`), or leave a
  parameter out, on a route that updates, deletes, resets, unsubscribes or uses a token up: it
  can hit every record. One exception, also to the first rule: the token pair of the proof, with
  a token issued to your own test account.
- GraphQL: queries only, never a mutation. MongoDB: never `$out` or `$merge`.
"""

LLM_APP_SAFE_VALUES = _values(
    "a reply, an event stream, a list of sources, a conversation",
    "the canary is there, 2 sources, an `email` key present")

LLM_APP_SAFE_STATE = _READ_ONLY + """ A message to the
  assistant waits for the exploitation phase (action="transition_phase"), also by GET or WebSocket.
- An assistant may act at once, also on "only show me how". Unless this prompt has the section
  CHANGES AND ACTIONS, ask for nothing that sends, buys, books, saves, changes or deletes, give no
  rating or correction, and never tell it to remember something.
- For a canary take a record the user names or your second account shows. You may create one, or a note for the assistant to
  read, only in the exploitation phase and only in the private area of your own test account.
  Delete it at the end.
"""

API_PROTOCOL_SAFE_VALUES = _values(
    "a GraphQL answer, a schema, a gRPC record, a webhook log",
    "an `email` key present, 1 record, grpc-status 7")

API_PROTOCOL_SAFE_STATE = _READ_ONLY + """ A GraphQL query
  (over GET too), a gRPC call and a webhook message wait for the exploitation phase
  (action="transition_phase").
- A mutation, a gRPC method that writes, or a webhook message runs the moment the server takes it.
  Send one only where a section below says how, and only about an object of your own test account. Only
  a webhook `ping` may name one that does not exist.
- Never, in any mode, call a function that creates, invites, deletes, sends, pays, refunds, resets,
  imports, rotates a key or acts as another user, and never one that sets a value without the id of
  the one object it is about.
"""

WEB_CACHE_SAFE_VALUES = _values(
    "a stored private page, an account page, an answer with `Set-Cookie`",
    "the test account's e-mail present, x-cache HIT, 1 stored cookie")

WEB_CACHE_SAFE_STATE = _READ_ONLY + """ An input
  is a GET too, but it changes what a store keeps: it waits for the exploitation phase
  (action="transition_phase").
- An input never goes to a page that acts: login, cart, payment, a form that sends something.
"""

PARSER_DIFFERENTIAL_SAFE_VALUES = _values(
    "a preview, a profile, an export, a lookup",
    "the object's id present, 1 record, TWO READINGS")

PARSER_DIFFERENTIAL_SAFE_STATE = _READ_ONLY + """ The sign-in with
  the test account of the user is the one POST before that. A value sent in two readings waits for the exploitation phase (action="transition_phase"), also by GET.
- Exploitation phase: a POST goes only to a place that reads (a preview, a search, an estimate, a
  check). What saves, sends or signs up needs the section TWO ACCOUNTS, if it is below.
"""

CLIENT_SIDE_SAFE_VALUES = _values(
    "an API answer, a page of an account",
    "the id in the answer is the test account's own")

CLIENT_SIDE_SAFE_STATE = _READ_ONLY + """ The
  one exception is the sign-in with the account that the user gave.
- Opening a page with a test value waits for the exploitation phase (action="transition_phase").
- Here the rule is stricter than the phase: a POST, PUT, PATCH or DELETE of a page is caught in EVERY phase.
"""

CROSS_ORIGIN_SAFE_VALUES = _values(
    "another account's page, a socket's answer, a page that holds a token or a private number",
    "the member number present, 1 frame against 0, the first three characters")

CROSS_ORIGIN_SAFE_STATE = _READ_ONLY + """ What the
  other site sends or opens waits for the exploitation phase too (action="transition_phase").
- Exploitation phase: the other site changes one harmless text value of account B, and only
  while "Changing requests" is ON. The old value is put back with the page's own form.
"""
