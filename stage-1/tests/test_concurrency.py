"""Concurrency: one effect per duplicate, and linearizable mutations."""
from __future__ import annotations

import json
import threading

from conftest import FEED, OPS, SCANNER


def run_together(calls):
    """Run every callable at once and return their results in order."""
    results = [None] * len(calls)
    barrier = threading.Barrier(len(calls))

    def one(index, call):
        barrier.wait()
        results[index] = call()

    threads = [threading.Thread(target=one, args=(index, call))
               for index, call in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def test_duplicate_requests_produce_one_effect(service, act):
    """Fifty identical requests with one key: one release, one answer."""
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    feed = service.client(FEED)
    answers = run_together([lambda: feed.post("/releases", body, "same")] * 50)
    assert len({json.dumps(one, sort_keys=True) for one in answers}) == 1
    assert answers[0][0] == 201
    assert service.client(FEED).post(
        "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "other")[0] == 409


def test_concurrent_scans_leave_one_consistent_state(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    scanner = service.client(SCANNER)
    calls = []
    for number in range(50):
        version = "1.0.0" if number % 2 else "1.1.0"
        calls.append(lambda v=version, n=number: scanner.post(
            "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": v}]}, f"s{n}"))
    answers = run_together(calls)
    assert all(one[0] == 200 for one in answers)
    listed = ops.get("/exposures")[1]["exposures"]
    running = ops.get("/deployments/d1")[1]["deployment"]["packages"]
    assert len(listed) == (1 if running[0]["version"] == "1.0.0" else 0)


def test_concurrent_plans_for_one_day_produce_one_plan(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    answers = run_together([
        lambda n=number: ops.post("/plans", {"day": 0, "slots": 1}, f"p{n}")
        for number in range(20)])
    assert sum(1 for one in answers if one[0] == 201) == 1
    assert sum(1 for one in answers if one[0] == 409) == 19


def test_concurrent_reads_see_a_consistent_state(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    answers = run_together([lambda: ops.get("/summary")] * 50)
    assert len({json.dumps(one, sort_keys=True) for one in answers}) == 1


def test_concurrent_releases_of_one_version_release_once(service):
    feed = service.client(FEED)
    answers = run_together([
        lambda n=number: feed.post("/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0}, f"r{n}")
        for number in range(30)])
    assert sum(1 for one in answers if one[0] == 201) == 1
    assert sum(1 for one in answers if one[0] == 409) == 29


def test_concurrent_token_rotation_leaves_one_token(service, ops):
    answers = run_together([
        lambda n=number: ops.post("/tokens", {"role": "feed", "token": f"feed-{n}",
                                              "day": 0}, f"t{n}")
        for number in range(20)])
    assert all(one[0] == 200 for one in answers)
    live = [number for number in range(20)
            if service.client(f"feed-{number}").get("/summary")[0] == 403]
    assert len(live) == 1


def test_a_read_never_sees_a_torn_state(service, act, ops):
    """Each response is a state the service really held: never half of a scan.

    The two endpoints are separate requests, so a scan may land between them; what
    must never happen is one response mixing two states.
    """
    act.release("1.0.0")
    act.advise()
    scanner = service.client(SCANNER)
    stop = threading.Event()
    seen = []

    def reader():
        while not stop.is_set():
            listed = ops.get("/exposures")[1]["exposures"]
            running = ops.get("/deployments/d1")[1]["deployment"]["packages"]
            seen.append((len(listed), tuple(one["version"] for one in running)))

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        for number in range(40):
            version = "1.0.0" if number % 2 else "1.1.0"
            scanner.post("/deployments/d1/scans",
                         {"day": 0, "packages": [{"package": "libz", "version": version}]},
                         f"s{number}")
    finally:
        stop.set()
        thread.join()
    assert seen
    for listed, running in seen:
        # before the first scan the deployment runs nothing, which is a real state
        assert running in ((), ("1.0.0",), ("1.1.0",)), seen
        assert listed in (0, 1), seen
        if listed == 1:
            assert running == ("1.0.0",), seen
