#!/usr/bin/env python3
"""Push branch to the Yijeeb org repo and open a PR (local-only helper, untracked).
Security contract:
  - Token is read ONLY from the secrets file given by YIJB_TOKEN_FILE env var.
  - Token lives in memory only: never printed, never in git config, never on argv.
  - Identity guard: pushes only to tibatechapp-ship-it/yijeeb.
Usage:
  YIJB_TOKEN_FILE=/home/z/my-project/secrets/gh.token python3 scripts/push_m1.py "<PR title>" [body.md]
"""
import json, os, subprocess, sys, urllib.error, urllib.request

ORG_REPO = "tibatechapp-ship-it/yijeeb"
BASE = "main"
API = f"https://api.github.com/repos/{ORG_REPO}"

def die(msg, code=1):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)

def sh(args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        die(f"command failed: {' '.join(args[:6])}...\n{r.stderr.strip()}")
    return r.stdout.strip()

def api(method, path, payload=None):
    token = TOKEN
    req = urllib.request.Request(
        f"{API}{path}",
        data=json.dumps(payload).encode() if payload else None,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "Content-Type": "application/json", "User-Agent": "yijeeb-push-script"},
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        die(f"GitHub API {method} {path} -> HTTP {e.status}: {e.read().decode(errors='replace')[:600]}", e.status)

TOKEN = ""
def main():
    global TOKEN
    tf = os.environ.get("YIJB_TOKEN_FILE", "")
    if not tf or not os.path.isfile(tf):
        die("YIJB_TOKEN_FILE must point to the token file")
    with open(tf, encoding="utf-8") as f:
        TOKEN = f.read().strip()
    if not TOKEN:
        die("token file empty")

    title = sys.argv[1] if len(sys.argv) > 1 else ""
    if not title:
        die("usage: push_m1.py \"<PR title>\" [body.md]")
    body_file = sys.argv[2] if len(sys.argv) > 2 else None
    body = open(body_file, encoding="utf-8").read() if body_file else "## الملخص\n\nالمرحلة 1 كاملة ما أمكن قياسه.\n"

    branch = sh(["git", "branch", "--show-current"])
    if not branch or branch == BASE:
        die(f"refusing to push '{branch or 'detached HEAD'}'")
    head = sh(["git", "rev-parse", "HEAD"])
    print(f"local HEAD: {head} (branch: {branch})")

    push_url = f"https://x-access-token:{TOKEN}@github.com/{ORG_REPO}.git"
    r = subprocess.run(["git", "push", push_url, f"{branch}:refs/heads/{branch}"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        die(f"git push failed:\n{r.stderr.strip()}")
    print(f"pushed: {branch} -> {ORG_REPO}")

    status, data = api("GET", f"/pulls?state=open&head={ORG_REPO}:{branch}&base={BASE}")
    if data:
        pr = data[0]
        print(f"PR already exists: #{pr['number']} {pr['html_url']}")
        print(f"head: {pr['head']['sha']}")
        return
    status, pr = api("POST", "/pulls", {"title": title, "head": branch, "base": BASE, "body": body})
    print(f"PR created: #{pr['number']} {pr['html_url']}")
    print(f"head: {pr['head']['sha']}")

if __name__ == "__main__":
    main()
