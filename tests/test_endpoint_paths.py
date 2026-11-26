"""graph_db/endpoint_paths.py: the one URL split and the one route template.

Every BaseURL/Endpoint writer splits a URL with split_url, and both fix-item
grouping and the agent finding id key on route_template, so a change here moves
graph identities. These pin the behaviour those keys depend on.

Run: ./redamon.sh test unit   (root-agent section)
"""
import os
import sys
import unittest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from graph_db.endpoint_paths import normalize_endpoint_path, route_template, split_url  # noqa: E402


class TestSplitUrl(unittest.TestCase):
    def test_query_and_fragment_are_dropped(self):
        self.assertEqual(split_url("https://app.example.test/orders/42?id=1&t=x#frag"),
                         ("https://app.example.test", "/orders/42"))

    def test_the_path_takes_the_endpoint_form(self):
        self.assertEqual(split_url("http://app.example.test/docs/")[1], "/docs")
        self.assertEqual(split_url("http://app.example.test")[1], "/")
        self.assertEqual(split_url("http://app.example.test/")[1], "/")

    def test_the_netloc_is_kept_verbatim(self):
        """A caller that needs a canonical host normalises first; the split
        never guesses, so two writers of one URL always agree."""
        self.assertEqual(split_url("https://App.Example.test:443/x")[0], "https://App.Example.test:443")
        self.assertEqual(split_url("http://[2001:db8::1]:8080/a")[0], "http://[2001:db8::1]:8080")

    def test_the_scheme_is_lowercased_by_urlparse(self):
        self.assertEqual(split_url("HTTPS://app.example.test/a")[0], "https://app.example.test")

    def test_it_agrees_with_normalize_endpoint_path(self):
        for path in ("/a/b/", "a", "", "/"):
            with self.subTest(path=path):
                self.assertEqual(split_url(f"https://h.example.test/{path.lstrip('/')}")[1],
                                 normalize_endpoint_path("/" + path.lstrip("/")))


class TestRouteTemplate(unittest.TestCase):
    def test_id_like_segments_become_one_route(self):
        for seg in ("42", "0", "0f8fad5b-d9cb-469f-a165-70867728950e", "a" * 16, "DEADBEEF" * 3):
            with self.subTest(seg=seg):
                self.assertEqual(route_template(f"/api/v1/orders/{seg}"), "/api/v1/orders/:id")

    def test_words_and_short_hex_stay(self):
        self.assertEqual(route_template("/api/v2/items"), "/api/v2/items")
        self.assertEqual(route_template("/cafe/beef"), "/cafe/beef")
        self.assertEqual(route_template("/users/42/orders/7"), "/users/:id/orders/:id")

    def test_empty_is_the_root(self):
        self.assertEqual(route_template(""), "/")
        self.assertEqual(route_template(None), "/")
        self.assertEqual(route_template("/"), "/")


if __name__ == "__main__":
    unittest.main()
