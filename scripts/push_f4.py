#!/usr/bin/env python3
"""
Push feat/zero-metadata-f4 to origin and open a PR automatically.

Security contract:
  - The token is read from the GITHUB_TOKEN environment variable ONLY.
  - The token is never printed, never written to disk, never embedded
    in the git config, and never included in commit/PR content.
  - Identity guard: refuses to act unless the remote is the Yijeeb org repo.

Usage (from repo root):
  GITHUB_TOKEN=<PAT> python3 scripts/push_f4.py
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

ORG_REPO = "tibatechapp-ship-it/yijeeb"
BRANCH = "feat/zero-metadata-f4"
BASE = "main"
API = f"https://api.github.com/repos/{ORG_REPO}"
CLEAN_URL = f"https://github.com/{ORG_REPO}.git"

TITLE = "F4: مجموعة Zero Metadata الكاملة + نسخ احتياطي مشفر وتوثيق رتشة وإصلاح CI (13 بندًا — 241/241 اختبارًا)"

BODY = """## الملخص

تنفيذ المرحلة F4 من خارطة طريق تحليل الـ 30 مشروعًا: مجموعة **Zero Metadata** كاملة تجعل الخادم أعمى تمامًا عن الميتاداتا (لا يرى النوع ولا الحجم الحقيقي ولا وقت الإرسال الدقيق)، إضافة إلى بنود UX وأدوات موثوقة.

**ملاحظة رخصة:** الأفكار مستخلصة من مشاريع مرجعية (SimpleX، nospeak، Axichat، DankChat، Chat Room، ViewCarousel، Kryfo...) بينما **التنفيذ كله أصلي ومكتوب من الصفر**، متوافق مع رخصة المشروع MIT — لا نسخ لأي كود GPL/AGPL.

## البنود المنفذة (13)

| # | البند | المصدر الفكري |
|---|---|---|
| ت1 | إبهام التاريخ (±5 أيام) | SimpleX |
| ت2 | إخفاء نوع الرسالة/الوسائط | nospeak |
| ت3 | الحشو بفئات 512B/1K/4K/16K | SimpleX |
| ت4 | Gift Wrap / AAD v4 | nospeak |
| ت5 | إعادة الاتصال المتينة | Axichat |
| ت6 | القواعد المحلية (تمييز/تجاهل) | DankChat |
| ت7 | الحشو متعدد المستويات | SimpleX |
| ت8 | توثيق الرتشة | — |
| ت15 | النسخ الاحتياطي المشفر | Kryfo |
| ت25 | الإشعارات المجمعة | DankChat |
| ت26 | الرد التلقائي | Watomatic |
| ت27 | الروابط المباشرة | openinwa |
| ت28 | PiP/Wake Lock | ViewCarousel |

## الاختبارات

- **241/241 ناجحة محليًا** (Node v24.23.0) — شاملة 5 ملفات اختبار جديدة: zero-metadata، giftwrap، local-rules، encrypted-backup، batched-push.
- **CI مُصلح على هذا الفرع**: `node-version` 22.14.0 → **24**، وإصلاح سطر `branches` التالف في `ci.yml` (كان سبب فشل CI المسبق على main).

## ما بعد الدمج

الانتقال إلى F5 (تعدد الأجهزة والخصوصية المتقدمة) وفق `docs/design-f5-f6.md`.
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

    # Identity guard: only ever operate on the Yijeeb org repo.
    remote = sh(["git", "remote", "get-url", "origin"])
    if ORG_REPO not in remote:
        die(f"identity guard: unexpected remote '{remote}' — refusing to act")

    head = sh(["git", "rev-parse", "HEAD"])
    print(f"local HEAD: {head}")

    # Push via one-off authenticated URL (token is NOT persisted anywhere).
    push_url = f"https://x-access-token:{token}@github.com/{ORG_REPO}.git"
    r = subprocess.run(
        ["git", "push", push_url, f"HEAD:refs/heads/{BRANCH}"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        die(f"git push failed:\n{r.stderr.strip()}")
    print(f"pushed: HEAD -> refs/heads/{BRANCH}")

    # Idempotency: if an open PR already exists for this branch, reuse it.
    status, data = api("GET", f"/pulls?state=open&head={ORG_REPO}:{BRANCH}&base={BASE}")
    if data:
        pr = data[0]
        print(f"PR already exists: #{pr['number']} {pr['html_url']}")
        print(f"head: {pr['head']['sha']}")
        return

    status, pr = api("POST", "/pulls", {
        "title": TITLE,
        "head": BRANCH,
        "base": BASE,
        "body": BODY,
    })
    print(f"PR created: #{pr['number']} {pr['html_url']}")
    print(f"head: {pr['head']['sha']}")


if __name__ == "__main__":
    main()
