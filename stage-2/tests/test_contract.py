"""The contract's shapes: validation, precedence, and every response envelope."""
from __future__ import annotations

import json

import pytest

from conftest import FEED, OPS, SCANNER, fleet


def code(answer):
    """The `error.code` of a refusal."""
    status, body = answer
    assert isinstance(body, dict) and isinstance(body.get("error"), dict), body
    return status, body["error"]["code"]


# ---- §4 the error envelope and unknown routes --------------------------------------------

@pytest.mark.parametrize("method,path", [
    ("GET", "/nope"), ("POST", "/nope"), ("GET", "/releases"), ("POST", "/exposures"),
    ("GET", "/deployments"), ("DELETE", "/health"), ("GET", "/health/extra"),
])
def test_unknown_routes_use_the_envelope(service, ops, method, path):
    status, body = service.call(method, path, {}, {"Authorization": f"Bearer {OPS}"})
    assert status == 404
    assert body["error"]["code"] == "not_found"


def test_health_needs_no_token(service):
    assert service.call("GET", "/health", {}, {}) == (200, {"status": "ok"})


# ---- §5 callers --------------------------------------------------------------------------

def test_a_missing_or_unknown_token_is_401(service):
    assert code(service.call("GET", "/summary", {}, {})) == (401, "unauthenticated")
    assert code(service.call("GET", "/summary", {},
                             {"Authorization": "Bearer nope"})) == (401, "unauthenticated")
    assert code(service.call("GET", "/summary", {},
                             {"Authorization": "Basic abc"})) == (401, "unauthenticated")


def test_a_known_token_without_the_right_is_403(service, team):
    assert code(team("t1").get("/summary")) == (403, "forbidden")
    assert code(team("t1").post("/releases",
                                {"package": "libz", "version": "1.0.0", "day": 0})) == \
        (403, "forbidden")


def test_another_teams_deployment_is_404_not_403(service, team):
    assert code(team("t2").get("/deployments/d1")) == (404, "not_found")
    assert code(team("t2").get("/exposures", deployment_id="d1")) == (404, "not_found")


def test_the_token_check_comes_before_the_body(service):
    """A bad token with a bad body is 401, not 422."""
    assert code(service.call("POST", "/releases", {}, {"Authorization": "Bearer nope"},
                             b"not json")) == (401, "unauthenticated")


def test_the_permission_check_comes_before_the_path(service, team):
    """A team asking for an unknown deployment's scan is 403: it may not scan at all."""
    assert code(team("t1").post("/deployments/nope/scans",
                                {"day": 0, "packages": []})) == (403, "forbidden")


def test_the_path_check_comes_before_the_body(service, scanner):
    assert code(scanner.post("/deployments/nope/scans", {"bad": 1})) == (404, "not_found")


# ---- §3 versions, names and ids ----------------------------------------------------------

@pytest.mark.parametrize("version", [
    "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3 ", " 1.2.3", "1.2.-3",
    "1.2.3a", "a.b.c", "", "1..3", "1234567890.0.0", "1.2.3\n", "1.2.3.0",
])
def test_a_bad_version_is_422(service, feed, version):
    assert code(feed.post("/releases", {"package": "libz", "version": version, "day": 0})) == \
        (422, "validation_failed")


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "999999999.999999999.999999999"])
def test_a_good_version_is_201(service, feed, version):
    assert feed.post("/releases", {"package": "libz", "version": version, "day": 0})[0] == 201


@pytest.mark.parametrize("package", ["Libz", "-libz", "lib_z", "libz ", "", "a" * 65,
                                     "libz\n", "lib z"])
def test_a_bad_package_name_is_422(service, feed, package):
    assert code(feed.post("/releases", {"package": package, "version": "1.0.0", "day": 0})) == \
        (422, "validation_failed")


@pytest.mark.parametrize("package", ["a", "libz", "a" * 64, "0day", "lib-z-2"])
def test_a_good_package_name_is_201(service, feed, package):
    assert feed.post("/releases", {"package": package, "version": "1.0.0", "day": 0})[0] == 201


# ---- §4 strict types ---------------------------------------------------------------------

@pytest.mark.parametrize("day", [True, False, 1.0, "1", None, [1], {"a": 1}])
def test_a_boolean_is_not_an_integer(service, feed, day):
    assert code(feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": day})) == \
        (422, "validation_failed")


@pytest.mark.parametrize("day", [-1, -100])
def test_a_negative_day_is_422(service, feed, day):
    assert code(feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": day})) == \
        (422, "validation_failed")


def test_an_unnamed_field_is_422(service, feed):
    assert code(feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0,
                                        "extra": 1})) == (422, "validation_failed")


def test_a_missing_field_is_422(service, feed):
    assert code(feed.post("/releases", {"package": "libz", "day": 0})) == \
        (422, "validation_failed")


def test_a_body_that_is_not_an_object_is_422(service, feed):
    assert code(service.call("POST", "/releases", {},
                             {"Authorization": f"Bearer {FEED}",
                              "Idempotency-Key": "k"}, b"[1,2]")) == \
        (422, "validation_failed")
    assert code(service.call("POST", "/releases", {},
                             {"Authorization": f"Bearer {FEED}",
                              "Idempotency-Key": "k"}, b"{")) == (422, "validation_failed")


# ---- §4 reset ----------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s"},
    {"teams": [{"team_id": "t1", "token": "a"}], "deployments": [],
     "feed_token": "a", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}],
     "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}],
     "deployments": [{"deployment_id": "d1", "team_id": "t9", "criticality": 3,
                      "windows": [0]}],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}],
     "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6,
                      "windows": [0]}],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}],
     "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                      "windows": []}],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}],
     "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                      "windows": [0, 0]}],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}],
     "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                      "windows": [7]}],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    {"teams": [{"team_id": "t1", "token": "a"}], "deployments": [],
     "feed_token": "f", "scanner_token": "s", "ops_token": "o", "extra": 1},
])
def test_an_invalid_reset_changes_nothing(service, ops, body):
    before = service.call("GET", "/summary", {}, {"Authorization": f"Bearer {OPS}"})
    status, answer = service.call("POST", "/_test/reset", {}, {},
                                  json.dumps(body).encode())
    assert (status, answer["error"]["code"]) == (422, "validation_failed")
    assert service.call("GET", "/summary", {}, {"Authorization": f"Bearer {OPS}"}) == before


def test_a_reset_clears_everything(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert ops.get("/exposures")[1]["exposures"]
    service.reset()
    assert ops.get("/exposures")[1] == {"exposures": [], "has_more": False}
    assert ops.get("/summary")[1] == {"day": 0, "open_exposures": 0, "overdue": 0,
                                      "exploited_open": 0, "risk": 0}


def test_a_reset_keeps_the_fleets_own_tokens(service):
    service.reset(fleet())
    assert service.call("GET", "/summary", {},
                        {"Authorization": f"Bearer {OPS}"})[0] == 200
    assert service.call("GET", "/summary", {},
                        {"Authorization": f"Bearer {SCANNER}"})[0] == 403


# ---- §3 stale time -----------------------------------------------------------------------

def test_a_lower_day_is_stale_and_changes_nothing(service, act, ops):
    assert act.release("1.0.0", day=5)[0] == 201
    assert code(act.release("1.1.0", day=4)) == (409, "stale_time")
    assert code(act.advise(day=1)) == (409, "stale_time")
    assert code(act.scan("d1", day=0, libz="1.0.0")) == (409, "stale_time")
    assert code(act.plan(day=2)) == (409, "stale_time")
    assert code(ops.post("/tokens", {"role": "feed", "token": "x", "day": 1})) == \
        (409, "stale_time")


def test_the_same_day_is_not_stale(service, act):
    assert act.release("1.0.0", day=5)[0] == 201
    assert act.release("1.1.0", day=5)[0] == 201


def test_a_refusal_does_not_raise_the_highest_day(service, act, ops):
    assert act.release("1.0.0", day=5)[0] == 201
    assert code(act.release("1.0.0", day=9)) == (409, "already_released")
    assert ops.get("/summary")[1]["day"] == 5


def test_stale_is_checked_after_the_body(service, act):
    """A stale request with a bad body is 422: the body is checked first."""
    assert act.release("1.0.0", day=5)[0] == 201
    assert code(act.release("bad", day=1)) == (422, "validation_failed")


def test_stale_is_checked_before_the_state(service, act):
    """A stale request for an already-released version is stale_time, not already_released."""
    assert act.release("1.0.0", day=5)[0] == 201
    assert code(act.release("1.0.0", day=1)) == (409, "stale_time")
