"""Rows EN7 and EN8: the module's own values against OpenLDAP, lxml and Java's XPath engine.

``values`` writes one line per XPath expression for XPathCheck.java; ``check`` asks lxml and
the directory, reads what Java answered, and prints the rows.
"""
import json
import random
import sys

sys.path.insert(0, "/repo")
from recon.injection_points.core import probes  # noqa: E402

XML = "<people>" + "".join(f"<p><id>{i}</id><name>{n}</name></p>" for i, n in enumerate(("alice", "bob", "carol"), 1)) + "</people>"


def expressions() -> list:
    """(label, form, the page's own query with the true value, with the false one)."""
    rng, rows = random.Random(7), []
    for mark, own, shape in (("'", "alice", "/people/p[name='%s']"), ('"', "alice", '/people/p[name="%s"]'), ("", "1", "/people/p[id=%s]")):
        for form in (probes.AND, probes.OR):
            if not mark and form == probes.OR:
                continue        # letters after a number are not a query, the module does not ask this
            # The page closes the last quote itself, so the value ends inside it.
            yes, no = (shape % p.value for p in probes.questions(own, rng, mark, form))
            rows.append((f"{form} with {mark or 'no quote'}", form, yes, no))
    return rows


def main() -> int:
    out = sys.argv[2]
    rows = expressions()
    if sys.argv[1] == "values":
        with open(f"{out}/people.xml", "w") as f:
            f.write(XML)
        with open(f"{out}/xpath.txt", "w") as f:
            f.writelines(f"{x}\n" for _, _, yes, no in rows for x in (yes, no))
        return 0
    from lxml import etree
    import ldap3
    root = etree.fromstring(XML)
    java = [int(line) for line in open(f"{out}/xpath-java.txt")]
    ok8 = True
    for i, (label, form, yes, no) in enumerate(rows):
        lx = [len(root.xpath(yes)), len(root.xpath(no))]
        jv = java[2 * i:2 * i + 2]
        # True keeps the entry (or gives every one), false gives none.
        want = [1, 0] if form == probes.AND else [3, 0]
        ok8 &= lx == want and jv == want
        print(f"  {label:22} true/false: lxml {lx}, java {jv}   {yes}")
    conn = ldap3.Connection(ldap3.Server("redamon-injection-ldap"), "cn=admin,dc=lab,dc=example", sys.argv[3], auto_bind=True)

    def count(value: str) -> int:
        conn.search("dc=lab,dc=example", f"(&(objectClass=inetOrgPerson)(cn={value}))", attributes=["cn"])
        return len(conn.entries)
    got = {mark: count(probes.wildcard(mark).value) for mark in (probes.WILDCARD, probes.CONTROL, probes.WILDCARD_ESCAPED)}
    print("  directory entries per value:", json.dumps(got))
    ok7 = got["*"] > 1 and got["~"] == 0 and got["\\2a"] == 0
    print(f"EN7  {'pass' if ok7 else 'FAIL'}  OpenLDAP: the wildcard matches, the control and its escaped spelling do not")
    print(f"EN8  {'pass' if ok8 else 'FAIL'}  lxml and Java: the true and the false question answer differently")
    return 0 if ok7 and ok8 else 1


if __name__ == "__main__":
    raise SystemExit(main())
