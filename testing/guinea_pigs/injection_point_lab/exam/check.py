"""Hold the exam's results against the thresholds of the test matrix (PLAN 20.A)."""
import json
import sys

out, rows = sys.argv[1], sys.argv[2:]


def read(name):
    return json.load(open(f"{out}/{name}.json"))


def score(name):
    return read(name)["score"]


def same_pages(first, *others):
    def pages(report):
        return sorted(report["found"]), sorted(x[0] for x in report["flagged"])
    return all(pages(read(first)) == pages(read(o)) for o in others)


CHECKS = {
    "EX1": lambda: [("found >= 55 of 56", score("ex1")["found"] >= 55 and score("ex1")["real"] == 56),
                    ("0 of 144 flagged", score("ex1")["flagged"] == 0 and score("ex1")["safe"] == 144),
                    ("requests <= 8500", score("ex1")["requests"] <= 8500)],
    "EX2": lambda: [("found >= 55 of 56", score("ex2")["found"] >= 55),
                    ("0 of 144 flagged", score("ex2")["flagged"] == 0),
                    ("requests <= 9000", score("ex2")["requests"] <= 9000)],
    "EX3": lambda: [("at most 1 of 459 flagged", score("ex3")["flagged"] <= 1 and score("ex3")["safe"] == 459)],
    "EX4": lambda: [("found >= 22 of 29", score("ex4")["found"] >= 22 and score("ex4")["real"] == 29),
                    ("at most 1 of 175 flagged", score("ex4")["flagged"] <= 1 and score("ex4")["safe"] == 175)],
    "EX5": lambda: [("found >= 22 of 29", score("ex5")["found"] >= 22),
                    ("at most 1 of 175 flagged", score("ex5")["flagged"] <= 1)],
    "EX6": lambda: [("found >= 25 of 56", score("ex6")["found"] >= 25), ("0 flagged", score("ex6")["flagged"] == 0),
                    ("no refused page is quiet", score("ex6")["quiet_but_refused"] == 0),
                    ("requests <= 16000", score("ex6")["requests"] <= 16000)],
    "EX7": lambda: [("EX1 twice more, same pages", same_pages("ex1", "ex7a", "ex7b")),
                    ("EX3 twice more, same pages", same_pages("ex3", "ex7c", "ex7d"))],
    "EX9": lambda: [("about 46 found", 43 <= score("ex9")["found"] <= 49),
                    ("about half the requests of EX1", score("ex9")["requests"] <= 0.65 * score("ex1")["requests"])],
}
failed = False
for row in rows:
    for text, passed in CHECKS[row]():
        failed |= not passed
        print(f"{row}  {'pass' if passed else 'FAIL'}  {text}")
sys.exit(failed)
