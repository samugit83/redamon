"""What the Injection Point Scan never requests, and which values a request may carry."""
from __future__ import annotations

import pytest

from recon.injection_points import safety
from recon.injection_points.collect import BODY, DECLARED, OBSERVED, QUERY, Field, Target
from recon.injection_points.core.probes import NARROW, WIDENING

HOST = "http://shop.example"


def target(path="/search", method="GET", fields=("q",), fmt="", **over):
    position = QUERY if method == "GET" else BODY
    entries = [f if isinstance(f, Field) else Field(f, position) for f in fields]
    one = Target(HOST, path, method, fmt or ("form" if method == "POST" else ""),
                 {(f.name, f.position): f for f in entries})
    for name, value in over.items():
        setattr(one, name, value)
    return one


def reason(*args, guard=lambda url: True, **over):
    return safety.skip_reason(target(*args, **over), guard)


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("path, why", [
    ("/cart/delete", "state_changing"), ("/account/unsubscribe", "state_changing"),
    ("/login", "login"), ("/password/reset", "state_changing"), ("/logout", "state_changing"),
    ("/item/{id}", "out_of_scope"), ("/assets/app.js", "out_of_scope"), ("/search", ""), ("/api/products", ""),
    # As the server reads it: requests sends `%64` as `d`, and a proxy may decode once more.
    ("/account/%64elete", "state_changing"), ("/%6cogin", "login"), ("/account/%2564elete", "state_changing"),
    ("/caf%C3%A9", ""), ("/100%", ""),
])
def test_a_path_that_changes_something_or_signs_in_is_never_requested(path, why, method):
    assert reason(path, method) == why


@pytest.mark.parametrize("method, why", [("GET", ""), ("POST", ""), ("PUT", "method"), ("PATCH", "method"),
                                         ("DELETE", "method")])
def test_only_get_and_post(method, why):
    assert reason("/api/products", method, fmt="json") == why


def test_a_route_only_a_specification_names_gets_no_post():
    assert reason("/api/products", "POST", declared_only=True) == "declared_only"
    assert reason("/api/products", "GET", declared_only=True) == ""


def test_what_the_scope_guard_refuses_is_not_requested():
    asked = []
    assert reason("/search", guard=lambda url: asked.append(url)) == "out_of_scope"
    assert asked == [HOST + "/search"]


@pytest.mark.parametrize("over, fields, path", [
    ({"ai_interface_type": "llm-chat"}, ("q",), "/search"), ({"ai_rag": True}, ("q",), "/search"),
    ({"ai_chat": True}, ("q",), "/search"), ({}, ("q",), "/v1/chat/completions"),
    ({}, ("message",), "/api/assistant"), ({}, ("prompt",), "/tools/copilot/ask"),
    ({}, ("prompt",), "/api/%63hat"), ({}, ("message",), "/api/%61ssistant"),
])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_page_that_talks_to_a_model_is_never_requested(over, fields, path, method):
    assert reason(path, method, fields, **over) == "ai_endpoint"


def test_an_ai_word_needs_a_prompt_field_and_the_label_non_llm_is_none():
    assert reason("/api/assistant", fields=("page",)) == ""
    assert reason("/search", ai_interface_type="non-llm") == ""


@pytest.mark.parametrize("field, why", [
    (Field("password", BODY), "login"), (Field("x", BODY, input_type="password"), "login"),
    (Field("cc_number", BODY), "payment"), (Field("ccNumber", BODY), "payment"), (Field("security", BODY), ""),
    (Field("avatar", BODY, input_type="file"), "file_upload"), (Field("csrf_token", BODY), "csrf"),
    (Field("__RequestVerificationToken", BODY), "csrf"), (Field("form_token", BODY, hidden=True), "csrf"),
    (Field("cvv", BODY), "payment"), (Field("card_number", BODY), "payment"), (Field("iban", BODY), "payment"),
    (Field("discard", BODY), ""), (Field("note", BODY), ""),
])
def test_a_form_with_such_a_field_is_not_sent(field, why):
    assert reason("/api/profile", "POST", ("name", field)) == why
    # The same field in the form of a GET page.
    assert reason("/profile", "GET", ("name", field), is_form=True) == why


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("name, value, why", [
    ("action", "delete", "state_changing"), ("do", "removeItem", "state_changing"), ("_method", "PUT", "state_changing"),
    ("wp_action", "cancel_order", "state_changing"), ("action", "view", ""), ("q", "delete", ""), ("sort_mode", "price", ""),
])
def test_an_action_named_in_a_value_counts_like_one_in_the_path(name, value, why, method):
    said = Field(name, QUERY if method == "GET" else BODY, value=value, value_from=OBSERVED)
    assert reason("/admin/items", method, ("id", said)) == why


@pytest.mark.parametrize("button, why", [(("go", "Delete account"), "state_changing"), (("logout", "1"), "state_changing"),
                                         (("send", "Send message"), ""), (("go", "Search"), "")])
def test_the_button_of_a_form_says_what_the_form_does(button, why):
    assert reason("/contact", "POST", ("message",), buttons=[button]) == why


def test_a_form_whose_buttons_nobody_read_gets_no_post():
    hidden = Field("action", QUERY, hidden=True)
    assert reason("/items", "POST", unread=True, is_form=True) == "form_unread"
    assert reason("/items", unread=True, is_form=True) == ""
    assert reason("/items", fields=("q", hidden), unread=True, is_form=True) == "form_unread"
    assert reason("/items", "POST", changes_state=True, is_form=True) == "state_changing"


@pytest.mark.parametrize("path, reads", [
    ("/products/search", True), ("/api/list.json", True), ("/order-list", True), ("/cart/add-to-list", False),
    ("/orders/update-list", False), ("/filters/saveFilter", False), ("/lists/import-list", False)])
def test_a_page_that_reads_has_no_word_that_writes(path, reads):
    assert safety.reads_only(path) is reads


def test_an_unknown_or_multipart_body_is_not_guessed():
    assert reason("/api/profile", "POST", fmt="multipart") == "multipart"
    one = target("/api/profile", "POST")
    one.body_format = ""
    assert safety.skip_reason(one, lambda url: True) == "format_unknown"


@pytest.mark.parametrize("name, value, archived, why", [
    ("code", "8f3a9b2c7d1e4f5a8f3a9b2c7d1e4f5a", False, "state_changing"),
    ("code", "8f3a9b2c7d1e4f5a8f3a9b2c7d1e4f5a", True, "state_changing"),
])
def test_a_one_time_link_is_not_opened(name, value, archived, why):
    seen = Field(name, QUERY, value=value, value_from=OBSERVED)
    assert reason("/invite", fields=(seen,), archive_only=archived) == why


def test_a_secret_in_an_address_is_somebodys_only_when_an_archive_gave_it():
    seen = Field("token", QUERY, value="Zx81kQpLm2", value_from=OBSERVED)
    assert reason("/reports", fields=("q", seen), archive_only=True) == "state_changing"
    assert reason("/reports", fields=("q", seen)) == ""
    declared = Field("token", QUERY, value="Zx81kQpLm2", value_from=DECLARED)
    assert reason("/reports", fields=("q", declared), archive_only=True) == ""


@pytest.mark.parametrize("method, path, widening", [
    ("GET", "/api/products", True), ("POST", "/search", True), ("POST", "/api/products/filter", True),
    ("POST", "/catalog/product-search", True), ("POST", "/find.php", True),
    ("POST", "/api/products", False), ("POST", "/search/save", False), ("POST", "/", False),
    ("POST", "/research", False), ("POST", "/update%3Fsearch", False), ("POST", "/%73earch", False),
])
def test_a_value_that_could_match_every_row_needs_a_page_that_only_reads(method, path, widening):
    assert safety.tiers(method, path) == ({NARROW, WIDENING} if widening else {NARROW})
