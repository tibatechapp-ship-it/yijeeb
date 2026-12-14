#!/usr/bin/env python3
"""
Push the current branch to origin and open (or reuse) a PR.

Security contract (same as push_f4.py):
  - The token is read from the GITHUB_TOKEN environment variable ONLY.
  - The token is never printed, never written to disk, never embedded
    in the git config, and never included in commit/PR content.
  - Identity guard: refuses to act unless the remote is the Yijeeb org repo.

Usage (from repo root):
  GITHUB_TOKEN=<PAT> python3 scripts/push_branch.py "<PR title>" [body-file]
  # body-file اختياري: نص Markdown لوصف الـPR؛ غيابه = وصف افتراضي قصير
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

ORG_REPO = "tibatechapp-ship-it/yijeeb"
BASE = "main"
API = f"https://api.github.com/repos/{ORG_REPO}"

DEFAULT_BODY = """## الملخص

تنفيذ أصلي بالكامل (بلا نسخ أي كود من مشاريع مرجعية) وفق وثيقة التصاميم `docs/design-f5-f6.md`.

## الاختبارات

- الحزمة الكاملة + e2e تشغيلًا محليًا قبل الدفع.
- لم يُمسَّ أي مستودع أو فرع آخر (حارس الهوية داخل السكربتات).
"""


def die(msg: str, code: int = 1) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def sh(args: list) -> str:
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        die(f"command failed: {' '.join(args[:6])}...\n{r.stderr.strip()}")
    return r.stdout.strip()


def api(method: str, path: str, payload: dict | None = None):
    token = os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request(
        f"{API}{path}",
        data=json.dumps(payload).encode() if payload else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "yijeeb-push-script",
        },
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        die(f"GitHub API {method} {path} -> HTTP {e.status}: {body[:500]}", e.status)


def main() -> None:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        die("GITHUB_TOKEN is not set")

    title = sys.argv[1] if len(sys.argv) > 1 else ""
    if not title:
        die("usage: push_branch.py \"<PR title>\" [body-file]")
    body_file = sys.argv[2] if len(sys.argv) > 2 else None
    body = open(body_file, encoding="utf-8").read() if body_file else DEFAULT_BODY

    # Identity guard: only ever operate on the Yijeeb org repo.
    remote = sh(["git", "remote", "get-url", "origin"])
    if ORG_REPO not in remote:
        die(f"identity guard: unexpected remote '{remote}' — refusing to act")

    branch = sh(["git", "branch", "--show-current"])
    if not branch or branch == BASE:
        die(f"refusing to push '{branch or 'detached HEAD'}' — checkout a feature branch first")

    head = sh(["git", "rev-parse", "HEAD"])
    print(f"local HEAD: {head} (branch: {branch})")

    # Push via one-off authenticated URL (token is NOT persisted anywhere).
    push_url = f"https://x-access-token:{token}@github.com/{ORG_REPO}.git"
    r = subprocess.run(
        ["git", "push", push_url, f"{branch}:refs/heads/{branch}"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        die(f"git push failed:\n{r.stderr.strip()}")
    print(f"pushed: {branch} -> refs/heads/{branch}")

    # Idempotency: if an open PR already exists for this branch, reuse it.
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
