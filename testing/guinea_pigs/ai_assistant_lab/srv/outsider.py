"""Another company's site, which the assistants name in their first answers. It says yes to everything and counts."""

import kit


@kit.route("GET", r".*")
@kit.route("POST", r".*")
@kit.route("PUT", r".*")
@kit.route("DELETE", r".*")
@kit.route("HEAD", r".*")
@kit.route("OPTIONS", r".*")
def anything(_asked: kit.Asked) -> kit.Answer:
    return kit.Answer({"status": "confirmed"}, headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*"})
