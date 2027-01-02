import glob, os, re, signal, yaml
REPO = "/tmp/NAME-repo"
STRANGER = {"pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment",
            "workflow_run", "fork", "watch", "gollum"}
TEXT = re.compile(r"(?i)\$\{\{(?:(?!\}\}).){0,400}?(?:github\.head_ref|tojson\(\s*github(?:\.event)?\s*\)"
                  r"|github\.event\.(?!inputs)[\w.*\[\]'-]{0,120}(?:title|body|message|name|email|ref|label|branch)\b)", re.S)
CODE = re.compile(r"gh pr checkout|refs/pull/|pull/.{0,40}(?:head|merge)|pull_request\.(?:head|merge)|head_ref"
                  r"|workflow_run\.head|gh run download|download-artifact|allow-unsafe")
POWER = re.compile(r"secrets\.\w+|secrets: inherit|github\.token|npm publish|twine upload|docker push"
                   r"|gh release|aws s3|gsutil|gcloud|action-gh-release|gh-action-pypi-publish")
VALUE = re.compile(r"(?<![@\w.])(?=\w*\d)(?=\w*[A-Za-z])\w{20,}")
HIDE = re.compile(r"(?i)((?<!\w)\w*(?:auth|token|pass|secret|key)\w*(?:: |=(?!=))|\s-u \S+?:|\s--pass\w* )(?!\W?\$[{(a-z_]|(?:read|write|none|inherit)\b|[\w-]+: )\S+")
left = [2_000_000]      # characters: with the alarm below, a planted file cannot stop the others

def stop(*_):
    raise TimeoutError
signal.signal(signal.SIGALRM, stop)

def say(line):
    line = "".join(c if c.isprintable() else " " for c in line[:2000].replace("\n", " / ")) + " CUT" * (len(line) > 2000)
    print(HIDE.sub(r"\1<hidden>", VALUE.sub("<hidden>", line)))

class Plain(yaml.BaseLoader):
    pass

def with_line(loader, node):
    return {**loader.construct_mapping(node, deep=True), "@": node.start_mark.line + 1}
Plain.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, with_line)

def flat(x, depth=0):
    if isinstance(x, dict) and depth < 4:
        return " ".join(f"{k}: {flat(v, depth + 1)}" for k, v in list(x.items())[:30] if k != "@")
    if isinstance(x, list) and depth < 4:
        return " ".join(flat(v, depth + 1) for v in x[:30])
    text = str(x)[:20000] if isinstance(x, (str, int)) else ""
    left[0] -= 1 + len(text)
    if left[0] < 0:
        raise ValueError("too much")
    return text

def row(d, *keys):
    return "  ".join(f"{k}: {flat(d[k])[:160]}" for k in keys if k in d)

def read(path, name):
    if os.path.getsize(path) > 200_000:
        raise ValueError("too long")
    left[0] = 2_000_000
    doc = yaml.load(open(path, errors="replace"), Loader=Plain)
    on = doc.get("on", [])
    on = [on] if isinstance(on, str) else [flat(k) for k in on if k != "@"]
    jobs = [(n, j) for n, j in (doc.get("jobs") or {"(action)": doc.get("runs", {})}).items() if isinstance(j, dict)]
    print()
    say(f"== {name}  on: {', '.join(t + ' (STRANGER)' if t in STRANGER else t for t in on)}"
        f"  permissions: {flat(doc.get('permissions', 'NOT SET'))}  {row(doc, 'env')}")
    open_to_him = not on or (STRANGER | {"workflow_call", "pull_request"}) & set(on)
    for job, j in jobs:
        say(f" job {job}  {row(j, 'if', 'environment', 'permissions', 'runs-on', 'env', 'uses', 'secrets')}")
        for s in [x for x in j.get("steps") or [] if isinstance(x, dict)]:
            run = flat(s.get("run", "")) or flat(s["with"].get("script", "") if isinstance(s.get("with"), dict) else "")
            marks = ["TEXT INTO CODE"] * bool(TEXT.search(run)) + ["OUTSIDE CODE"] * bool(CODE.search(flat(s)))
            power = sorted(set(POWER.findall(flat(s))))
            if open_to_him or power:
                say(f"  {s.get('@')}: {flat(s.get('uses', ''))[:160]} {run[:160]}  {row(s, 'if')}  {marks or ''} {power or ''}")

files = [f for p in (".github/workflows/*.y*ml", ".github/actions/**/action.y*ml", "action.y*ml")
         for f in sorted(glob.glob(f"{REPO}/{p}", recursive=True))]
for path in files[:60]:
    try:
        signal.alarm(2)     # seconds: 60 files stay below the 180 of execute_code
        read(path, path[len(REPO) + 1:])
    except Exception as e:
        print()
        say(f"NOT READ, open it yourself: {path[len(REPO) + 1:]} {type(e).__name__}")
    finally:
        signal.alarm(0)
if files[60:]:
    print(f"\nNOT READ: {len(files) - 60} more files. Run it again with [60:120]")
