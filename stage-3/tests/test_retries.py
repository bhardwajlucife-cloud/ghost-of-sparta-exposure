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


# ---- §13 import validation is total ------------------------------------------------------
#
# Every case below is a document the service did not produce. Each must be refused
# with 422 validation_failed and change nothing -- never raise, never drop the
# connection, never install a partial state.

def exported(service, act, ops):
    """An export of a small but complete state, as a mutable document."""
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise(severity=95)
    act.scan("d1", day=2, libz="1.0.0")
    act.flag(day=3)
    act.plan(day=7, slots=1)
    return ops.get("/_test/export")[1]


def reseal(document):
    """Recompute the digest, so the document is well-formed but its payload is not."""
    from app.state import digest
    document["digest"] = digest(document["payload"])
    return document


def refused(service, ops, document):
    """Import `document`; assert 422 validation_failed and no change."""
    before = ops.get("/summary")
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert status == 422, (status, body)
    assert body["error"]["code"] == "validation_failed", body
    assert ops.get("/summary") == before
    return body


def test_a_deployment_without_last_scan_day_is_refused(service, act, ops):
    """The reported crash: a missing nested field must be 422, not a dropped connection."""
    document = exported(service, act, ops)
    del document["payload"]["deployments"]["d1"]["last_scan_day"]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["team_id", "criticality", "windows", "packages"])
def test_a_deployment_missing_a_field_is_refused(service, act, ops, field):
    document = exported(service, act, ops)
    del document["payload"]["deployments"]["d1"][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["introduced", "fixed"])
def test_an_advisory_range_missing_a_field_is_refused(service, act, ops, field):
    """The reported crash at the range's `fixed`."""
    document = exported(service, act, ops)
    del document["payload"]["advisories"]["A1"]["ranges"][0][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["deployment_id", "package", "version"])
def test_a_plan_upgrade_missing_a_field_is_refused(service, act, ops, field):
    """The reported crash at an upgrade's `package`."""
    document = exported(service, act, ops)
    del document["payload"]["plans"]["7"]["upgrades"][0][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["package", "version", "opened_day", "fix_by"])
def test_an_exposure_missing_a_field_is_refused(service, act, ops, field):
    document = exported(service, act, ops)
    del document["payload"]["exposures"]["d1"]["A1"][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["advisory_id", "package", "ranges", "severity",
                                   "likelihood", "published_day", "exploited_day"])
def test_an_advisory_missing_a_field_is_refused(service, act, ops, field):
    document = exported(service, act, ops)
    del document["payload"]["advisories"]["A1"][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["day", "slots", "upgrades"])
def test_a_plan_missing_a_field_is_refused(service, act, ops, field):
    document = exported(service, act, ops)
    del document["payload"]["plans"]["7"][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["deployment_id", "day", "criticality", "windows"])
def test_a_change_missing_a_field_is_refused(service, act, ops, field):
    document = exported(service, act, ops)
    document["payload"]["changes"] = [{"deployment_id": "d1", "day": 2,
                                       "criticality": 3, "windows": [0]}]
    del document["payload"]["changes"][0][field]
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("field", ["path", "body", "status", "response"])
def test_a_cached_response_missing_a_field_is_refused(service, act, ops, field):
    """The reported hole: a cache entry with no `response` must not be importable."""
    document = exported(service, act, ops)
    document["payload"]["idem"].append(
        ["feed", "bad-cache", {"path": "/releases",
                               "body": '{"day":0,"package":"libz","version":"1.0.0"}',
                               "status": 201, "response": {"release": {}}}])
    del document["payload"]["idem"][-1][2][field]
    refused(service, ops, reseal(document))


def test_a_cached_response_that_is_not_an_object_is_refused(service, act, ops):
    document = exported(service, act, ops)
    document["payload"]["idem"].append(["feed", "bad-cache", "not an object"])
    refused(service, ops, reseal(document))


def test_a_cached_response_with_a_bad_status_is_refused(service, act, ops):
    document = exported(service, act, ops)
    document["payload"]["idem"].append(
        ["feed", "bad-cache", {"path": "/releases", "body": "{}", "status": "201",
                               "response": {}}])
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("payload", [
    {"teams": {}, "tokens": {}, "taken": [], "deployments": {}, "releases": {},
     "advisories": {}, "exposures": {}, "plans": {}, "changes": [], "idem": []},
    {"teams": {}, "tokens": {}, "taken": [], "deployments": {}, "releases": {},
     "advisories": {}, "exposures": {}, "plans": {}, "changes": [], "idem": [],
     "highest_day": -1, "seq": 0},
    {"teams": {}, "tokens": {}, "taken": [], "deployments": {}, "releases": {},
     "advisories": {}, "exposures": {}, "plans": {}, "changes": [], "idem": [],
     "highest_day": 0, "seq": "0"},
    {"teams": [], "tokens": {}, "taken": [], "deployments": {}, "releases": {},
     "advisories": {}, "exposures": {}, "plans": {}, "changes": [], "idem": [],
     "highest_day": 0, "seq": 0},
])
def test_a_payload_missing_a_top_level_field_is_refused(service, ops, payload):
    refused(service, ops, reseal({"format": "exposure/stage-1", "version": 1,
                                  "payload": payload}))


def test_a_well_formed_export_still_imports(service, act, ops, tmp_path):
    """The regression tests above must not have made a real export unimportable."""
    document = exported(service, act, ops)
    other = Service(tmp_path / "other")
    status, _ = other.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert status == 204
    assert other.client(OPS).get("/summary") == ops.get("/summary")
    assert other.client(OPS).get("/exposures") == ops.get("/exposures")


def test_a_refused_import_leaves_the_service_serving(service, act, ops):
    """After a refused import the service still answers, and its cache still works."""
    document = exported(service, act, ops)
    del document["payload"]["deployments"]["d1"]["last_scan_day"]
    refused(service, ops, reseal(document))
    body = {"package": "libz", "version": "2.0.0", "day": 7}
    first = service.client(FEED).post("/releases", body, "after-refusal")
    assert first[0] == 201
    assert service.client(FEED).post("/releases", body, "after-refusal") == first


# ---- §13 the loader's remaining assumptions ----------------------------------------------
#
# The cases above remove a field. These add one, or give one the wrong type, and
# each must be refused the same way: 422, no mutation, no dropped connection.

def sentinel(service, ops):
    """A pre-import state to prove a refused import changed nothing.

    Returns a callable that re-reads it: a release, the summary, and a working
    retry of that release's key.
    """
    # a version and day the export does not already hold, so the sentinel is a real write
    body = {"package": "libz", "version": "5.0.0", "day": 7}
    first = service.client(FEED).post("/releases", body, "sentinel")
    assert first[0] == 201

    def read():
        return (ops.get("/summary"),
                ops.get("/deployments/d1"),
                service.client(FEED).post("/releases", body, "sentinel"))

    return read


@pytest.mark.parametrize("where,field", [
    ("deployments", "extra"),
    ("advisories", "extra"),
    ("exposures", "extra"),
    ("plans", "extra"),
    ("changes", "extra"),
    ("idem", "extra"),
])
def test_an_unknown_nested_field_is_refused(service, act, ops, where, field):
    """§4's allowlist applies to an import's nested objects too."""
    document = exported(service, act, ops)
    payload = document["payload"]
    if where == "deployments":
        payload["deployments"]["d1"][field] = 1
    elif where == "advisories":
        payload["advisories"]["A1"][field] = 1
    elif where == "exposures":
        payload["exposures"]["d1"]["A1"][field] = 1
    elif where == "plans":
        payload["plans"]["7"][field] = 1
    elif where == "changes":
        payload["changes"] = [{"deployment_id": "d1", "day": 2, "criticality": 3,
                               "windows": [0], field: 1}]
    else:
        payload["idem"].append(["feed", "k", {"path": "/releases", "body": "{}",
                                              "status": 201, "response": {}, field: 1}])
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("where,field,value", [
    ("deployments", "criticality", "3"),
    ("deployments", "windows", "0"),
    ("deployments", "packages", {}),
    ("deployments", "last_scan_day", "0"),
    ("advisories", "severity", True),
    ("advisories", "ranges", {}),
    ("exposures", "opened_day", 1.5),
    ("plans", "slots", True),
    ("plans", "upgrades", {}),
    ("changes", "windows", [0, 0]),
    ("idem", "status", "201"),
    ("idem", "response", []),
])
def test_a_wrongly_typed_nested_field_is_refused(service, act, ops, where, field, value):
    document = exported(service, act, ops)
    payload = document["payload"]
    if where == "deployments":
        payload["deployments"]["d1"][field] = value
    elif where == "advisories":
        payload["advisories"]["A1"][field] = value
    elif where == "exposures":
        payload["exposures"]["d1"]["A1"][field] = value
    elif where == "plans":
        payload["plans"]["7"][field] = value
    elif where == "changes":
        payload["changes"] = [{"deployment_id": "d1", "day": 2, "criticality": 3,
                               "windows": [0], field: value}]
    else:
        payload["idem"].append(["feed", "k", {"path": "/releases", "body": "{}",
                                              "status": 201, "response": {}, field: value}])
    refused(service, ops, reseal(document))


@pytest.mark.parametrize("mutate", [
    lambda p: p["deployments"].__setitem__("d1", "not an object"),
    lambda p: p["advisories"].__setitem__("A1", []),
    lambda p: p["exposures"].__setitem__("d1", []),
    lambda p: p["exposures"].__setitem__("nope", {}),
    lambda p: p["exposures"]["d1"].__setitem__("nope", {}),
    lambda p: p["plans"].__setitem__("7", []),
    lambda p: p["plans"].__setitem__("seven", {"day": 7, "slots": 1, "upgrades": []}),
    lambda p: p["changes"].append("not an object"),
    lambda p: p["idem"].append(["feed", "k"]),
    lambda p: p["idem"].append(["feed", "k", {"path": "no-slash", "body": "{}",
                                              "status": 201, "response": {}}]),
    lambda p: p["idem"].append(["feed", "k", {"path": "/releases", "body": "{}",
                                              "status": 204, "response": {}}]),
    lambda p: p["releases"].append({"ecosystem": "plain", "package": "libz",
                                    "version": "not a version"}),
    lambda p: p["releases"].append({"ecosystem": "pip", "package": "libz",
                                    "version": "1.0.0"}),
    lambda p: p["releases"].append({"ecosystem": "plain", "package": "libz"}),
    lambda p: p["yanks"].append({"ecosystem": "plain", "package": "libz",
                                 "version": "9.9.9"}),
    lambda p: p["freezes"].append({"deployment_id": "nope", "from": 1, "until": 2,
                                   "day": 0}),
    lambda p: p["freezes"].append({"deployment_id": "d1", "from": 5, "until": 2,
                                   "day": 0}),
    lambda p: p["tokens"].__setitem__("orphan", "team:t9"),
    lambda p: p["taken"].append(1),
])
def test_a_structurally_wrong_payload_is_refused(service, act, ops, mutate):
    document = exported(service, act, ops)
    mutate(document["payload"])
    refused(service, ops, reseal(document))


def test_a_refused_import_leaves_a_sentinel_untouched(service, act, ops):
    """The Planner's requirement: prove nothing moved, including a working retry."""
    document = exported(service, act, ops)   # build the export first: it mutates state
    read = sentinel(service, ops)
    before = read()
    del document["payload"]["deployments"]["d1"]["last_scan_day"]
    refused(service, ops, reseal(document))
    assert read() == before


def test_every_reported_reproduction_leaves_the_sentinel_untouched(service, act, ops):
    """All four of the Checker's reproductions, each against the same sentinel."""
    document = exported(service, act, ops)   # build the export first: it mutates state
    read = sentinel(service, ops)
    before = read()

    def missing_last_scan_day(d):
        del d["payload"]["deployments"]["d1"]["last_scan_day"]

    def range_without_fixed(d):
        d["payload"]["advisories"]["A1"]["ranges"][0].pop("fixed")

    def upgrade_without_package(d):
        d["payload"]["plans"]["7"]["upgrades"][0].pop("package")

    def cache_without_response(d):
        d["payload"]["idem"].append(["feed", "bad-cache",
                                     {"path": "/releases", "body": "{}", "status": 201}])

    for mutate in (missing_last_scan_day, range_without_fixed, upgrade_without_package,
                   cache_without_response):
        copy = json.loads(json.dumps(document))
        mutate(copy)
        refused(service, ops, reseal(copy))
        assert read() == before


def test_a_malformed_import_never_answers_5xx(service, act, ops):
    """A malformed document is a client error, never a server error."""
    document = exported(service, act, ops)
    del document["payload"]["deployments"]["d1"]["last_scan_day"]
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(reseal(document)).encode())
    assert status == 422
    assert body["error"]["code"] == "validation_failed"
