"""Retries (§12), durability across a kill, and state transfer (§13)."""
from __future__ import annotations

import json

import pytest

from conftest import FEED, OPS, SCANNER, Service, fleet


def code(answer):
    """The `error.code` of a refusal."""
    status, body = answer
    return status, body["error"]["code"]


# ---- §12 idempotency ---------------------------------------------------------------------

@pytest.mark.parametrize("key", [None, "", "k" * 201])
def test_a_missing_or_invalid_key_is_422(service, feed, key):
    headers = {"Authorization": f"Bearer {FEED}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    status, body = service.call("POST", "/releases", {}, headers,
                                json.dumps({"package": "libz", "version": "1.0.0",
                                            "day": 0}).encode())
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_a_key_of_200_characters_is_allowed(service, feed):
    assert feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                     "k" * 200)[0] == 201


def test_a_repeat_returns_the_first_response(service, feed):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = feed.post("/releases", body, "same")
    assert first[0] == 201
    assert feed.post("/releases", body, "same") == first


def test_a_repeat_does_not_release_twice(service, feed):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    feed.post("/releases", body, "same")
    feed.post("/releases", body, "same")
    assert feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                     "other")[0] == 409


def test_a_refusal_is_cached_too(service, feed):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    feed.post("/releases", body, "first")
    refused = feed.post("/releases", body, "second")
    assert code(refused) == (409, "already_released")
    assert feed.post("/releases", body, "second") == refused


def test_a_repeat_is_recognised_before_stale_time(service, feed):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = feed.post("/releases", body, "same")
    feed.post("/releases", {"package": "libz", "version": "2.0.0", "day": 9}, "later")
    assert feed.post("/releases", body, "same") == first


def test_the_same_key_with_a_different_body_is_409(service, feed):
    feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "same")
    assert code(feed.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0},
                          "same")) == (409, "idempotency_key_reuse")


def test_the_same_key_on_a_different_path_is_409(service, feed):
    feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "same")
    assert code(feed.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                          "ranges": [{"introduced": None, "fixed": None}],
                                          "severity": 10, "likelihood": 10, "day": 0},
                          "same")) == (409, "idempotency_key_reuse")


def test_a_key_is_scoped_to_the_caller_not_the_token(service, feed, ops):
    """The feed keeps its keys when ops gives it a new token."""
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = feed.post("/releases", body, "same")
    assert ops.post("/tokens", {"role": "feed", "token": "feed-2", "day": 0}, "t1")[0] == 200
    rotated = service.client("feed-2")
    assert rotated.post("/releases", body, "same") == first


def test_two_callers_may_use_the_same_key(service, feed, scanner):
    assert feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                     "same")[0] == 201
    assert scanner.post("/deployments/d1/scans", {"day": 0, "packages": []},
                        "same")[0] == 200


def test_a_repeat_of_a_scan_changes_nothing(service, act, ops):
    act.release("1.0.0")
    act.advise()
    body = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
    first = service.client(SCANNER).post("/deployments/d1/scans", body, "s1")
    assert first[0] == 200
    assert service.client(SCANNER).post("/deployments/d1/scans", body, "s1") == first
    assert len(ops.get("/exposures")[1]["exposures"]) == 1


def test_a_repeat_of_a_plan_does_not_plan_twice(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    first = ops.post("/plans", {"day": 0, "slots": 1}, "p1")
    assert first[0] == 201
    assert ops.post("/plans", {"day": 0, "slots": 1}, "p1") == first


# ---- durability --------------------------------------------------------------------------

def test_state_survives_a_kill(tmp_path):
    """A new store over the same folder sees every acknowledged mutation."""
    folder = tmp_path / "data"
    first = Service(folder)
    first.reset()
    feed, scanner, ops = (first.client(t) for t in (FEED, SCANNER, OPS))
    feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r1")
    feed.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "r2")
    feed.post("/advisories", {"advisory_id": "A1", "package": "libz",
                              "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                              "severity": 95, "likelihood": 10, "day": 0}, "a1")
    scanner.post("/deployments/d1/scans",
                 {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    plan = ops.post("/plans", {"day": 0, "slots": 1}, "p1")
    summary = ops.get("/summary")
    exposures = ops.get("/exposures")

    second = Service(folder)          # no shutdown: the first store is simply abandoned
    assert second.client(OPS).get("/summary") == summary
    assert second.client(OPS).get("/exposures") == exposures
    assert second.client(OPS).post("/plans", {"day": 0, "slots": 1}, "p1") == plan
    assert second.client(FEED).post("/releases",
                                    {"package": "libz", "version": "1.0.0", "day": 0},
                                    "r1")[0] == 201


def test_a_cached_response_survives_a_kill(tmp_path):
    folder = tmp_path / "data"
    first = Service(folder)
    first.reset()
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    answer = first.client(FEED).post("/releases", body, "same")
    second = Service(folder)
    assert second.client(FEED).post("/releases", body, "same") == answer


def test_a_reset_survives_a_kill(tmp_path):
    folder = tmp_path / "data"
    first = Service(folder)
    first.reset()
    first.client(FEED).post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r")
    first.reset(fleet(deployments=1))
    second = Service(folder)
    assert second.client(OPS).get("/summary")[1]["day"] == 0
    assert second.client(OPS).get("/deployments/d1")[0] == 200
    assert second.client(OPS).get("/deployments/d2")[0] == 404


def test_the_log_is_compacted_and_still_replays(tmp_path):
    """Many records force a snapshot; the state after it is still exact."""
    folder = tmp_path / "data"
    first = Service(folder)
    first.reset()
    feed = first.client(FEED)
    for number in range(1200):
        assert feed.post("/releases", {"package": "libz", "version": f"1.0.{number}",
                                       "day": 0}, f"r{number}")[0] == 201
    summary = first.client(OPS).get("/summary")
    second = Service(folder)
    assert second.client(OPS).get("/summary") == summary
    assert second.client(FEED).post("/releases",
                                    {"package": "libz", "version": "2.0.0", "day": 0},
                                    "again")[0] == 201


# ---- §13 state transfer ------------------------------------------------------------------

def test_an_export_imports_into_a_fresh_service(service, act, ops, tmp_path):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise(severity=95)
    act.scan("d1", day=2, libz="1.0.0")
    act.flag(day=3)
    act.plan(day=3, slots=1)
    document = ops.get("/_test/export")[1]

    other = Service(tmp_path / "other")
    status, _ = other.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert status == 204
    assert other.client(OPS).get("/summary") == ops.get("/summary")
    assert other.client(OPS).get("/exposures") == ops.get("/exposures")
    assert other.client(OPS).get("/deployments/d1") == ops.get("/deployments/d1")
    assert other.client(OPS).get("/advisories/A1") == ops.get("/advisories/A1")


def test_an_import_keeps_the_token_history(service, act, ops, tmp_path):
    act.release("1.0.0")
    assert ops.post("/tokens", {"role": "feed", "token": "feed-2", "day": 0}, "t1")[0] == 200
    document = ops.get("/_test/export")[1]
    other = Service(tmp_path / "other")
    other.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert other.client("feed-token").get("/summary")[0] == 401
    assert other.client("feed-2").post(
        "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "r")[0] == 201
    assert other.client(OPS).post(
        "/tokens", {"role": "feed", "token": "feed-token", "day": 0}, "t2")[1][
        "error"]["code"] == "token_taken"


def test_an_import_keeps_cached_responses(service, act, ops, tmp_path):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    answer = service.client(FEED).post("/releases", body, "same")
    document = ops.get("/_test/export")[1]
    other = Service(tmp_path / "other")
    other.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert other.client(FEED).post("/releases", body, "same") == answer


def test_an_import_keeps_the_highest_day(service, act, ops, tmp_path):
    act.release("1.0.0", day=40)
    document = ops.get("/_test/export")[1]
    other = Service(tmp_path / "other")
    other.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert other.client(OPS).get("/summary")[1]["day"] == 40
    assert other.client(FEED).post("/releases",
                                   {"package": "libz", "version": "1.1.0", "day": 39},
                                   "r")[1]["error"]["code"] == "stale_time"


@pytest.mark.parametrize("document", [
    {}, {"format": "exposure/stage-1"}, {"format": "other", "version": 1, "payload": {}},
    {"format": "exposure/stage-1", "version": 1, "payload": {}, "digest": "x"},
    {"format": "exposure/stage-1", "version": 1, "payload": {"teams": {}}, "digest": "x"},
    [1, 2, 3], "text", 42,
])
def test_an_import_of_a_foreign_document_is_422(service, ops, document):
    before = ops.get("/summary")
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert (status, body["error"]["code"]) == (422, "validation_failed")
    assert ops.get("/summary") == before


def test_a_tampered_export_is_422(service, act, ops):
    act.release("1.0.0")
    document = ops.get("/_test/export")[1]
    document["payload"]["highest_day"] = 999
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert (status, body["error"]["code"]) == (422, "validation_failed")
    assert ops.get("/summary")[1]["day"] == 0


def test_an_import_replaces_everything(service, act, ops, tmp_path):
    act.release("1.0.0")
    document = ops.get("/_test/export")[1]
    act.release("1.1.0", day=1)
    assert ops.get("/summary")[1]["day"] == 1
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert ops.get("/summary")[1]["day"] == 0
    assert service.client(FEED).post("/releases",
                                     {"package": "libz", "version": "1.1.0", "day": 0},
                                     "r")[0] == 201
