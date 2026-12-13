#!/usr/bin/env python3
"""Poll CI check-runs for a commit SHA until all complete. Token from env only."""
import json
import os
import sys
import time
import urllib.request

ORG_REPO = "tibatechapp-ship-it/yijeeb"
HDR = {
    "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
    "Accept": "application/vnd.github+json",
    "User-Agent": "yijeeb-ci-poll",
}


def get(path):
    req = urllib.request.Request(f"https://api.github.com/repos/{ORG_REPO}{path}", headers=HDR)
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())


def main():
    sha = sys.argv[1]
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 540
    deadline = time.time() + timeout
    while time.time() < deadline:
        d = get(f"/commits/{sha}/check-runs")
        runs = d.get("check_runs", [])
        if runs:
            line = " | ".join(f"{r['name']}:{r['status']}/{r.get('conclusion')}" for r in runs)
            print(line, flush=True)
            if all(r["status"] == "completed" for r in runs):
                ok = all(r.get("conclusion") == "success" for r in runs)
                print("ALL_COMPLETED", "SUCCESS" if ok else "FAILED")
                sys.exit(0 if ok else 2)
        else:
            print("no check-runs yet...", flush=True)
        time.sleep(40)
    print("TIMEOUT waiting for CI")
    sys.exit(3)


if __name__ == "__main__":
    main()
