"""Measure the service at spec §2's maximum data volume.

Builds a fleet of 20 teams, 300 deployments, 100 packages, 3,000 releases,
600 advisories and 30 packages per deployment, then times the reads, writes,
plans, reset and export/import against the spec's budgets.
"""
from __future__ import annotations

import json
import random
import sys
import time

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8099"
LIMIT = 1.0
RESET_LIMIT = 10.0

client = httpx.Client(base_url=BASE, timeout=30.0)
worst = {"read": 0.0, "write": 0.0, "plan": 0.0, "reset": 0.0, "import": 0.0}
keys = 0


def key():
    global keys
    keys += 1
    return f"perf-{keys}"


def call(method, path, token=None, body=None, idem=False, limit=LIMIT):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if idem:
        headers["Idempotency-Key"] = key()
    started = time.monotonic()
    resp = client.request(method, path, json=body, headers=headers)
    elapsed = time.monotonic() - started
    assert elapsed < limit, f"{method} {path} took {elapsed:.3f}s (limit {limit}s)"
    return resp, elapsed


def version(n):
    return f"{n // 10000}.{(n // 100) % 100}.{n % 100}"


rng = random.Random(7)
teams = [{"team_id": f"t{i:02}", "team_id_": None} for i in range(20)]
reset = {
    "teams": [{"team_id": f"t{i:02}", "token": f"team-token-{i:02}"} for i in range(20)],
    "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20:02}",
                     "criticality": rng.randint(1, 5),
                     "windows": sorted(rng.sample(range(7), rng.randint(1, 3)))}
                    for i in range(300)],
    "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
}

resp, elapsed = call("POST", "/_test/reset", body=reset, limit=RESET_LIMIT)
worst["reset"] = elapsed
assert resp.status_code == 204, resp.text
print(f"reset 300 deployments: {elapsed:.3f}s")

packages = [f"lib{i:03}" for i in range(100)]
released: dict[str, list[str]] = {p: [] for p in packages}
for number in range(3000):
    package = packages[number % 100]
    v = version(len(released[package]))
    resp, elapsed = call("POST", "/releases", "feed-token",
                         {"package": package, "version": v, "day": 0}, idem=True)
    assert resp.status_code == 201, resp.text
    released[package].append(v)
    worst["write"] = max(worst["write"], elapsed)
print(f"3000 releases: slowest write {worst['write']:.3f}s")

for number in range(600):
    package = packages[number % 100]
    history = released[package]
    low = rng.randrange(max(1, len(history) - 3))
    high = rng.randrange(low + 1, len(history))
    resp, elapsed = call("POST", "/advisories", "feed-token",
                         {"advisory_id": f"ADV-{number:04}", "package": package,
                          "ranges": [{"introduced": history[low], "fixed": history[high]}],
                          "severity": rng.randint(5, 100),
                          "likelihood": rng.randint(1, 900), "day": 0}, idem=True)
    assert resp.status_code == 201, resp.text
    worst["write"] = max(worst["write"], elapsed)
print(f"600 advisories: slowest write {worst['write']:.3f}s")

for number in range(300):
    deployment_id = f"d{number:03}"
    chosen = rng.sample(packages, 30)
    body = {"day": 0, "packages": [{"package": p, "version": rng.choice(released[p])}
                                   for p in sorted(chosen)]}
    resp, elapsed = call("POST", f"/deployments/{deployment_id}/scans", "scanner-token",
                         body, idem=True)
    assert resp.status_code == 200, resp.text
    worst["write"] = max(worst["write"], elapsed)
print(f"300 scans of 30 packages: slowest write {worst['write']:.3f}s")

resp, elapsed = call("GET", "/exposures", "ops-token")
worst["read"] = max(worst["read"], elapsed)
total = len(resp.json()["exposures"])
print(f"exposures listed: {total} open, first page {elapsed:.3f}s")

resp, elapsed = call("GET", "/summary", "ops-token")
worst["read"] = max(worst["read"], elapsed)
print(f"summary: {elapsed:.3f}s {resp.json()}")

for day in range(180):
    resp, elapsed = call("POST", "/plans", "ops-token", {"day": day, "slots": 36}, idem=True)
    assert resp.status_code == 201, resp.text
    worst["plan"] = max(worst["plan"], elapsed)
    if day % 60 == 0:
        print(f"  day {day}: plan {elapsed:.3f}s, "
              f"{len(resp.json()['plan']['upgrades'])} upgrades")
print(f"180 plans: slowest {worst['plan']:.3f}s")

resp, elapsed = call("GET", "/_test/export", limit=RESET_LIMIT)
document = resp.json()
print(f"export: {elapsed:.3f}s, {len(json.dumps(document)) // 1024} KiB")

resp, elapsed = call("POST", "/_test/import", body=document, limit=RESET_LIMIT)
worst["import"] = elapsed
assert resp.status_code == 204, resp.text
print(f"import: {elapsed:.3f}s")

resp, elapsed = call("GET", "/summary", "ops-token")
print(f"summary after import: {elapsed:.3f}s {resp.json()}")

print()
print("budgets: read/write/plan < 1s, reset/import < 10s")
for name, value in worst.items():
    budget = RESET_LIMIT if name in ("reset", "import") else LIMIT
    print(f"  {name:7s} {value:.3f}s  {'ok' if value < budget else 'OVER BUDGET'}")
