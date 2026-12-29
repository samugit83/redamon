import glob, os, re, yaml
REPO = "/tmp/NAME-repo"
STRANGER = {"pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment",
            "workflow_run", "fork", "watch", "gollum"}
TEXT = re.compile(r"\$\{\{[^}]*(?:github\.head_ref|github\.event\.(?!inputs)[\w.*\[\]'-]*"
                  r"(?:title|body|message|name|email|ref|label|branch))\b[^}]*\}\}")
CODE = re.compile(r"gh pr checkout|refs/pull/|pull/.{0,40}(?:head|merge)|pull_request\.(?:head|merge)|head_ref"
                  r"|workflow_run\.head|gh run download|download-artifact|allow-unsafe")
POWER = re.compile(r"secrets\.\w+|secrets: inherit|github\.token|npm publish|twine upload|docker push"
                   r"|gh release|aws s3|gsutil|gcloud|action-gh-release|gh-action-pypi-publish")
VALUE = re.compile(r"(?<![@\w.])(?=\w*\d)(?=\w*[A-Za-z])\w{20,}")

def say(line):
    print(VALUE.sub("<hidden>", line))

class Plain(yaml.BaseLoader):
    pass

def with_line(loader, node):
    return {**loader.construct_mapping(node, deep=True), "@": node.start_mark.line + 1}
Plain.add_constructor("tag:yaml.org,2002:map", with_line)

def flat(x, depth=0):
    if isinstance(x, dict) and depth < 4:
        return " ".join(f"{k}: {flat(v, depth + 1)}" for k, v in list(x.items())[:30] if k != "@")
    if isinstance(x, list) and depth < 4:
        return " ".join(flat(v, depth + 1) for v in x[:30])
    return str(x)[:20000] if isinstance(x, (str, int)) else ""

def row(d, *keys):
    return "  ".join(f"{k}: {flat(d[k])[:160]}" for k in keys if k in d)

for path in [f for p in (".github/workflows/*.y*ml", ".github/actions/**/action.y*ml", "action.y*ml")
             for f in sorted(glob.glob(f"{REPO}/{p}", recursive=True))][:60]:
    name = path[len(REPO) + 1:]
    try:
        if os.path.getsize(path) > 200_000:
            raise ValueError("too long")
        doc = yaml.load(open(path, errors="replace"), Loader=Plain)
        on = doc.get("on", [])
        on = [on] if isinstance(on, str) else [k for k in on if k != "@"]
        jobs = [(n, j) for n, j in (doc.get("jobs") or {"(action)": doc.get("runs", {})}).items() if isinstance(j, dict)]
    except Exception as e:
        print("\nNOT READ, open it yourself:", name, type(e).__name__)
        continue
    say(f"\n== {name}  on: {', '.join(t + ' (STRANGER)' if t in STRANGER else t for t in on)}"
          f"  permissions: {flat(doc.get('permissions', 'NOT SET'))}  {row(doc, 'env')}")
    open_to_him = not on or (STRANGER | {"workflow_call", "pull_request"}) & set(on)
    for job, j in jobs:
        say(f" job {job}  {row(j, 'if', 'environment', 'permissions', 'runs-on', 'env', 'uses', 'secrets')}")
        for s in [x for x in j.get("steps") or [] if isinstance(x, dict)]:
            run = flat(s.get("run", "")) or flat(s["with"].get("script", "") if isinstance(s.get("with"), dict) else "")
            marks = ["TEXT INTO CODE"] * bool(TEXT.search(run)) + ["OUTSIDE CODE"] * bool(CODE.search(flat(s)))
            power = sorted(set(POWER.findall(flat(s))))
            if open_to_him or power:
                say(f"  {s['@']}: {s.get('uses', '')} {' / '.join(run.split(chr(10)))[:160]}  {row(s, 'if')}"
                    f"  {marks or ''} {power or ''}")
