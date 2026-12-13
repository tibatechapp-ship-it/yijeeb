#!/usr/bin/env python3
"""Diagnose CI failures: list runs/jobs/steps for a SHA and tail failed job logs."""
import json
import os
import sys
import urllib.request

ORG = "tibatechapp-ship-it/yijeeb"
H = {
    "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
    "Accept": "application/vnd.github+json",
    "User-Agent": "yijeeb-ci-diag",
}


def get(path, raw=False):
    req = urllib.request.Request(f"https://api.github.com/repos/{ORG}{path}", headers=H)
    with urllib.request.urlopen(req) as r:
        b = r.read()
        return b if raw else json.loads(b.decode())


def main():
    sha = sys.argv[1]
    runs = get(f"/actions/runs?head_sha={sha}")["workflow_runs"]
    print("runs:", [(r["id"], r["name"], r["conclusion"]) for r in runs])
    for run in runs:
        jobs = get(f"/actions/runs/{run['id']}/jobs")["jobs"]
        for j in jobs:
            print(f"job {j['id']} [{j['name']}] -> {j['conclusion']}")
            for s in j["steps"]:
                if s["conclusion"] not in ("success", "skipped"):
                    print(f"    step [{s['name']}] -> {s['conclusion']}")
        for j in jobs:
            if j["conclusion"] == "failure":
                try:
                    logs = get(f"/actions/jobs/{j['id']}/logs", raw=True).decode(errors="replace")
                    lines = logs.splitlines()
                    print(f"===== last 70 log lines of [{j['name']}] =====")
                    print("\n".join(lines[-70:]))
                except Exception as e:
                    print("log fetch failed:", e)


if __name__ == "__main__":
    main()
