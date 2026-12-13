#!/usr/bin/env python3
"""Poll workflow runs for a SHA until all complete (robust against phantom check-runs)."""
import json
import os
import sys
import time
import urllib.request

ORG = "tibatechapp-ship-it/yijeeb"
H = {
    "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
    "Accept": "application/vnd.github+json",
    "User-Agent": "yijeeb-runs-poll",
}


def get(path):
    req = urllib.request.Request(f"https://api.github.com/repos/{ORG}{path}", headers=H)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode())


def main():
    sha = sys.argv[1]
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 480
    deadline = time.time() + timeout
    while time.time() < deadline:
        runs = get(f"/actions/runs?head_sha={sha}")["workflow_runs"]
        # CodeQL (analysis) reports on its own schedule; treat CI + CodeQL both.
        summary = [(r["name"], r["status"], r["conclusion"]) for r in runs]
        print(summary, flush=True)
        if runs and all(r["status"] == "completed" for r in runs):
            ok = all(r["conclusion"] == "success" for r in runs)
            print("ALL_RUNS_COMPLETED", "SUCCESS" if ok else "FAILED")
            sys.exit(0 if ok else 2)
        time.sleep(40)
    print("TIMEOUT waiting for workflow runs")
    sys.exit(3)


if __name__ == "__main__":
    main()
