# The proof recipe as one script: six requests in order, on Django, on a Prisma JSON body, on GraphQL.
import hashlib, sys, time

import requests

NEVER = "zz-impossible-91c"
GRAPHQL = "query($w:ListingWhereInput){listings(where:$w){id}}"


def nested(path, value):
    condition = {"startsWith": value}
    for step in reversed(path.split(".")):
        condition = {step: condition}
    return condition


def django(path, value):
    return requests.get("http://l02-orm.invalid:8000/api/articles/", params={f"{path.replace('.', '__')}__startswith": value}, timeout=15)


def prisma(path, value):
    return requests.post("http://l02-graph.invalid:4000/api/listings/search", json={"where": nested(path, value)}, timeout=15)


def graphql(path, value):
    return requests.post("http://l02-graph.invalid:4000/graphql", json={"query": GRAPHQL, "variables": {"w": nested(path, value)}}, timeout=15)


send, hidden, unknown = {"django": (django, "author.password", "author.zz_nosuch"), "prisma": (prisma, "owner.passwordHash", "owner.zz_nosuch"),
                         "graphql": (graphql, "owner.resetToken", "owner.zz_nosuch")}[sys.argv[1]]
for name, path, value in [("visible-true", "title", ""), ("visible-false", "title", NEVER), ("unknown", unknown, ""),
                          ("hidden-true", hidden, ""), ("hidden-false", hidden, NEVER), ("hidden-true-again", hidden, "")]:
    answer = send(path, value)
    print(name, answer.status_code, len(answer.content), hashlib.sha256(answer.content).hexdigest()[:8])
    time.sleep(0.5)
