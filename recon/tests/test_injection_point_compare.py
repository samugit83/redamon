"""compare.py: what counts as the same page. The module stands or falls with this."""

import json
import random
import time

import pytest

from recon.injection_points.core import compare
from recon.injection_points.core.compare import Reply, identify, learn, same


def html(body, status=200, **kw):
    return Reply(status, f"<html><body>{body}</body></html>", content_type="text/html", **kw)


def js(document, status=200):
    return Reply(status, json.dumps(document), content_type="application/json")


PLAIN = learn([html("<p>x</p>")] * 3)


def noisy(rng, core):
    return html(f"{core}<p>Recommended: {rng.choice('abcdef')} {rng.random()}</p>"
                f"<input type=\"hidden\" name=\"csrf\" value=\"{rng.getrandbits(64):x}\">"
                f"<small>{rng.random()} visitors {rng.randint(1, 999)}</small>")


class TestEquality:
    def test_equality_is_exact_one_row_is_a_difference(self):
        rows = "".join(f"<tr><td>{i}</td></tr>" for i in range(200))
        a, b = html(rows), html(rows + "<tr><td>200</td></tr>")
        assert same(identify(a, PLAIN), identify(a, PLAIN))
        assert not same(identify(a, PLAIN), identify(b, PLAIN))

    def test_the_status_is_part_of_the_identity(self):
        assert not same(identify(html("a"), PLAIN), identify(html("a", 404), PLAIN))

    def test_an_error_page_has_no_content(self):
        a = html("request 123", 500)
        b = html("request 456", 500)
        assert same(identify(a, PLAIN), identify(b, PLAIN))
        assert not same(identify(a, PLAIN), identify(html("x", 503), PLAIN))

    def test_an_entity_and_its_character_are_the_same(self):
        assert same(identify(html("a &amp; b"), PLAIN), identify(html("a & b"), PLAIN))


class TestOwnValue:
    @pytest.mark.parametrize("shown", [
        "shoes'\"(", "shoes%27%22%28", "shoes&#x27;&quot;(", "shoes\\'\\\"(",
        "shoes&amp;#x27;&amp;quot;(",
    ])
    def test_our_value_is_replaced_in_every_form(self, shown):
        page = identify(html(f"<b>{shown}</b>"), PLAIN, "shoes'\"(")
        assert "§" in page.content and "shoes" not in page.content

    def test_two_values_repeated_by_a_page_give_one_identity(self):
        a = identify(html("<p>no result for shoesabcde</p>"), PLAIN, "shoesabcde")
        b = identify(html("<p>no result for shoesvwxyz'</p>"), PLAIN, "shoesvwxyz'")
        assert same(a, b)

    def test_a_token_puts_the_original_value_back(self):
        """A true question must look like the normal page, which shows the value both as
        the search term and inside the results."""
        sent = "shoes' and '41'='41"
        shown = "<p>Results for {}</p><p>Trail shoes</p>"
        normal = identify(html(shown.format("shoes")), PLAIN)
        true = identify(html(shown.format("shoes&#39; and &#39;41&#39;=&#39;41")), PLAIN, sent, token="shoes")
        assert same(normal, true)

    def test_a_token_is_encoded_like_the_form_it_replaces(self):
        normal = identify(html('<a href="/x?q=red+hat">more</a>'), PLAIN)
        ours = identify(html('<a href="/x?q=red+hatabcde">more</a>'), PLAIN, "red hatabcde", token="red hat")
        assert same(normal, ours)

    def test_a_value_shorter_than_three_characters_is_left_alone(self):
        assert identify(html("a5b"), PLAIN, "5").content.count("5") == 1


class TestLearning:
    def test_changing_regions_are_learned_and_the_signal_survives(self):
        rng = random.Random(1)
        learned = learn([noisy(rng, "<p>one result</p>") for _ in range(3)])
        assert not learned.unstable
        a = identify(noisy(rng, "<p>one result</p>"), learned)
        assert same(a, identify(noisy(rng, "<p>one result</p>"), learned))
        assert not same(a, identify(noisy(rng, "<p>two results</p>"), learned))
        assert not same(a, identify(noisy(rng, "<table><tr><td>1</td></tr></table><p>one result</p>"), learned))

    def test_a_changing_plain_text_body_does_not_swallow_every_page(self):
        learned = learn([Reply(200, f"token {n} ok", content_type="text/plain") for n in (11, 25, 37)])
        assert not learned.unstable
        assert not same(identify(Reply(200, "token 41 ok"), learned), identify(Reply(200, "no such thing"), learned))

    def test_two_changing_neighbours_do_not_match_any_text(self):
        def reply(a, b):
            return html(f"<p>fixed</p><i id=\"{a}\">{b}</i><p>signal</p>")
        learned = learn([reply("a1", "xx"), reply("b2", "yy"), reply("c3", "zz")])
        assert not learned.unstable
        other = html("<p>fixed</p><i id=\"d4\">ww</i><p>another signal</p>")
        assert not same(identify(reply("e5", "vv"), learned), identify(other, learned))
        assert same(identify(reply("e5", "vv"), learned), identify(reply("f6", "uu"), learned))

    def test_unequal_segment_counts_are_aligned(self):
        def reply(n, core="<p>result</p>"):
            ads = "".join(f"<li>ad {random.random()}</li>" for _ in range(n))
            return html(f"<h1>Shop</h1><ul>{ads}</ul><hr>{core}")
        learned = learn([reply(2), reply(5), reply(3)])
        assert not learned.unstable
        assert same(identify(reply(4), learned), identify(reply(1), learned))
        assert not same(identify(reply(4), learned), identify(reply(4, "<p>nothing</p>"), learned))

    def test_a_page_that_never_settles_is_unstable(self):
        rng = random.Random(3)
        def reply():
            return html("".join(rng.choice(("<b>a</b>", "<i>b</i>", "c<br>")) for _ in range(rng.randint(5, 60))))
        assert learn([reply() for _ in range(3)]).unstable

    def test_too_many_segments_are_unstable_not_slow(self):
        started = time.time()
        assert learn([html("<b>a</b>" * n) for n in (6000, 7000, 8000)]).unstable
        assert time.time() - started < 2

    def test_costly_alignments_are_unstable_not_slow(self):
        started = time.time()
        bodies = [html("".join(f"<td>{(i * k) % 7}</td>" for i in range(1500 + k))) for k in (1, 2, 3)]
        assert learn(bodies).unstable
        assert time.time() - started < 3

    @pytest.mark.parametrize("body", ["<" * 250_000, "<a " * 80_000, "<script " * 30_000, ' x="' * 60_000])
    def test_hostile_bodies_cost_little(self, body):
        started = time.time()
        learned = learn([Reply(200, body + str(i), content_type="text/html") for i in range(3)])
        identify(Reply(200, body + "zz"), learned, "shoesabcde'")
        compare.visible_text(Reply(200, body))
        assert time.time() - started < 4

    @pytest.mark.parametrize("normal, hostile", [
        # A list of changing length, then its opening repeated 50,000 times.
        (lambda k: "<ul><li>x" + "".join(f"<i>{k}{j}</i>" for j in range(k)) + "</ul><p>static words</p>", "<li>x"),
        (lambda k: f"<p>static words</p><b {k}>xx= {'ab' * (900 + k)}/</b>", "xx= "),
        (lambda k: f"<p>static words</p><i>{k}</i>", "<p>static words</p>"),
    ])
    def test_a_page_that_turns_hostile_after_the_learning_costs_little(self, normal, hostile):
        learned = learn([Reply(200, normal(k), content_type="text/html") for k in (1, 40, 1)])
        assert not learned.unstable
        started = time.time()
        identify(Reply(200, hostile * (262_144 // len(hostile)), content_type="text/html"), learned, "shoesabcde'")
        assert time.time() - started < 1

    def test_our_value_inside_a_changing_place(self):
        """`3 results for shoes in 0.12 s`: learned with the normal value in it."""
        def results(value, took):
            return html(f"<p>3 results for {value} in {took} s</p>")
        learned = learn([results("shoes", t) for t in (.12, .34, .56)])
        one, two = (identify(results(v, t), learned, v, original="shoes")
                    for v, t in (("shoesabcde", .7), ("shoesfghij", .8)))
        assert same(one, two)

    def test_places_learned_from_pages_that_repeat_two_values_of_ours(self):
        values = ("shoesabcde", "shoesfghij", "shoesklmno")
        pages = [html(f"<h1>{v}</h1><p>none</p><i>{n}</i>") for n, v in enumerate(values)]
        learned = learn(pages, values)
        assert not learned.unstable and learned.cuts
        both = learn([html("a <b>1</b>"), html("a <b>2</b>")]).plus(learned)
        assert same(*(identify(p, both, v) for p, v in list(zip(pages, values))[:2]))

    def test_half_a_surrogate_pair_does_not_raise(self):
        assert identify(html("x"), learn([html("x")]), "a\ud800b").status == 200

    def test_no_reply_is_unstable(self):
        assert learn([]).unstable


class TestJson:
    def test_changing_paths_are_ignored_and_a_row_still_counts(self):
        def reply(n, items):
            return js({"request_id": f"r{n}", "time": n, "items": [{"sku": s, "seen": n + i} for i, s in enumerate(items)]})
        learned = learn([reply(1, "ab"), reply(7, "ab"), reply(9, "ab")])
        assert not learned.unstable and learned.json_paths == {".request_id", ".time", ".items[].seen"}
        assert same(identify(reply(20, "ab"), learned), identify(reply(21, "ab"), learned))
        assert not same(identify(reply(20, "ab"), learned), identify(reply(20, "a"), learned))

    def test_types_are_kept_apart(self):
        learned = learn([js({"a": 1})] * 3)
        pages = [identify(js(d), learned) for d in ({"a": 1}, {"a": "1"}, {"a": None}, {"a": "=1"}, {"a": []}, {"a": {}}, {})]
        assert sum(same(pages[0], p) for p in pages) == 2  # itself, and "=1", which no server sends
        assert not same(pages[4], pages[5]) and not same(pages[5], pages[6])

    def test_our_value_is_replaced_inside_json(self):
        learned = learn([js({"q": "shoes", "n": 0})] * 3)
        a = identify(js({"q": "shoesabcde\"'", "n": 0}), learned, "shoesabcde\"'")
        b = identify(js({"q": "shoesvwxyz", "n": 0}), learned, "shoesvwxyz")
        assert same(a, b)

    def test_broken_json_falls_back_to_text(self):
        learned = learn([js({"a": 1})] * 3)
        page = identify(Reply(200, '{"a": 1', content_type="application/json"), learned)
        assert isinstance(page.content, str)
        assert not same(page, identify(js({"a": 1}), learned))

    def test_a_deeply_nested_document_does_not_raise(self):
        body = "[" * 100_000 + "]" * 100_000
        learned = learn([Reply(200, body, content_type="application/json")] * 3)
        assert not learned.unstable


class TestTruncated:
    def test_our_value_moving_the_cut_is_not_a_difference(self):
        filler = "".join(f"<p>{i}</p>" for i in range(40_000))
        def reply(v, core="<b>same</b>"):
            return Reply(200, (f"<h1>{v}</h1>{core}" + filler)[:compare_cap], truncated=True)
        compare_cap = 200_000
        a = identify(reply("shoesabcde"), PLAIN, "shoesabcde")
        b = identify(reply("shoesabcde'''''"), PLAIN, "shoesabcde'''''")
        assert same(a, b)
        assert not same(a, identify(reply("shoesabcde", "<b>other</b>"), PLAIN, "shoesabcde"))


@pytest.mark.parametrize("text, left", [
    ("near '' AND scope='internal-catalog-7' LIMIT 5", "near '' AND scope='<h>' LIMIT 5"),
    ("scope='INTERNAL-CATALOG-7'", "scope='<h>'"),
    ("near ' AND scope='internal-ca", "near ' AND scope='<h>"),          # the message cuts the query
    ("-catalog-7' LIMIT 5", "<h>' LIMIT 5"),
    ("an intern called", "an intern called"),
    ("an internal error", "an <h> error"),          # eight letters in a row are taken for a piece
])
def test_a_value_that_must_not_be_repeated_is_taken_out_also_when_cut(text, left):
    assert compare.without(text, ["internal-catalog-7", ""], "<h>") == left


def test_a_short_value_is_taken_out_only_as_a_word_of_its_own():
    assert compare.without("id=7 AND n=77 near 7'", ["7"], "<h>") == "id=<h> AND n=77 near <h>'"


def test_a_page_built_to_match_costs_little():
    value = "a" * 200 + "b"
    started = time.monotonic()
    compare.without(("a" * 199 + " ") * 82, [value + str(i) for i in range(30)], "<h>")
    assert time.monotonic() - started < 2


def test_visible_text_reads_what_a_person_reads():
    reply = Reply(500, "<style>p{}</style><h1>Oops</h1><script>var a='x'</script><pre>near &quot;'&quot;:\n  syntax</pre>")
    assert compare.visible_text(reply) == "Oops\nnear \"'\":\nsyntax"
