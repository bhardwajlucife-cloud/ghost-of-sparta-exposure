"""Stage 2 takes over a stage-1 service's state (stage 2, "Upgrades").

The documents here are produced by the real stage-1 code, loaded from the
`stage-1` folder beside this one, so the format is the format stage 1 actually
wrote rather than a hand-written guess.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

import pytest

STAGE_1 = pathlib.Path(__file__).resolve().parents[2] / "stage-1"


def stage1():
    """The stage-1 `app` package, loaded under its own name."""
    if "stage1_app" in sys.modules:
        return sys.modules["stage1_app"]
    spec = importlib.util.spec_from_file_location(
        "stage1_app", STAGE_1 / "app" / "__init__.py",
        submodule_search_locations=[str(STAGE_1 / "app")])
    module = importlib.util.module_from_spec(spec)
    sys.modules["stage1_app"] = module
    spec.loader.exec_module(module)
    for name in ("api", "state", "store", "domain", "errors", "validate", "versions"):
        path = STAGE_1 / "app" / f"{name}.py"
        if not path.exists():
            continue
        sub = importlib.util.spec_from_file_location(f"stage1_app.{name}", path)
        loaded = importlib.util.module_from_spec(sub)
        sys.modules[f"stage1_app.{name}"] = loaded
        sub.loader.exec_module(loaded)
    return module


def stage1_export(tmp_path):
    """A stage-1 export of a small but complete state, and the responses it cached."""
    stage1()
    store_mod = sys.modules["stage1_app.store"]
    api_mod = sys.modules["stage1_app.api"]
    store = store_mod.Store(tmp_path / "s1")
    api = api_mod.Api(store)

    def call(method, path, token=None, body=None, key=None):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if key:
            headers["Idempotency-Key"] = key
        return api.handle(method, path, {}, headers,
                          json.dumps(body).encode() if body is not None else b"")

    reset = {"teams": [{"team_id": "t1", "token": "team-token-t1"}],
             "deployments": [{"deployment_id": "d1", "team_id": "t1",
                              "criticality": 3, "windows": [0]}],
             "feed_token": "feed-token", "scanner_token": "scanner-token",
             "ops_token": "ops-token"}
    assert call("POST", "/_test/reset", body=reset)[0] == 204
    assert call("POST", "/releases", "feed-token",
                {"package": "libz", "version": "1.0.0", "day": 0}, "r1")[0] == 201
    assert call("POST", "/releases", "feed-token",
                {"package": "libz", "version": "1.1.0", "day": 0}, "r2")[0] == 201
    assert call("POST", "/advisories", "feed-token",
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                 "severity": 95, "likelihood": 100, "day": 0}, "a1")[0] == 201
    assert call("POST", "/deployments/d1/scans", "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s1")[0] == 200
    assert call("POST", "/plans", "ops-token", {"day": 7, "slots": 1}, "p1")[0] == 201
    # a cached refusal too, so both kinds of cached response cross the boundary
    assert call("POST", "/releases", "feed-token",
                {"package": "libz", "version": "1.0.0", "day": 0}, "r3")[0] == 409
    document = call("GET", "/_test/export")[1]
    return document, {
        "release": call("POST", "/releases", "feed-token",
                        {"package": "libz", "version": "1.0.0", "day": 0}, "r1"),
        "refusal": call("POST", "/releases", "feed-token",
                        {"package": "libz", "version": "1.0.0", "day": 0}, "r3"),
    }


def test_a_stage_1_export_imports(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    assert document["format"] == "exposure/stage-1"
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert status == 204, body


def test_a_stage_1_import_normalizes_packages_to_plain(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    deployment = ops.get("/deployments/d1")[1]["deployment"]
    assert deployment["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert deployment["last_scan_day"] == 2
    listed = ops.get("/exposures")[1]["exposures"]
    assert [(one["ecosystem"], one["package"], one["opened_day"], one["fix_by"])
            for one in listed] == [("plain", "libz", 2, 9)]
    assert ops.get("/advisories/A1")[1]["advisory"]["ecosystem"] == "plain"


def test_a_stage_1_import_keeps_the_highest_day(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert ops.get("/summary")[1]["day"] == 7
    status, body = service.client("feed-token").post(
        "/releases", {"package": "libz", "version": "2.0.0", "day": 6}, "stale")
    assert (status, body["error"]["code"]) == (409, "stale_time")


def test_a_stage_1_import_keeps_the_plan(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    status, body = ops.post("/plans", {"day": 7, "slots": 1}, "again")
    assert (status, body["error"]["code"]) == (409, "already_planned")


def test_a_stage_1_cached_response_replays_exactly(service, tmp_path):
    """A response completed before the export repeats as stage 1 wrote it: no ecosystem."""
    document, answers = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    feed = service.client("feed-token")
    replayed = feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r1")
    assert replayed == answers["release"]
    assert "ecosystem" not in replayed[1]["release"]
    refused = feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r3")
    assert refused == answers["refusal"]


def test_a_stage_1_import_keeps_the_token_history(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    assert service.client("team-token-t1").get("/deployments/d1")[0] == 200
    assert ops.post("/tokens", {"role": "feed", "token": "feed-token", "day": 7},
                    "t1")[1]["error"]["code"] == "token_taken"


def test_a_stage_1_import_continues_the_quarter(service, ops, tmp_path):
    """After the import the quarter goes on: a new scan, a new plan, a new exposure."""
    document, _ = stage1_export(tmp_path)
    service.call("POST", "/_test/import", {}, {}, json.dumps(document).encode())
    scanner = service.client("scanner-token")
    assert scanner.post("/deployments/d1/scans",
                        {"day": 8, "packages": [{"package": "libz", "version": "1.1.0"}]},
                        "s2")[0] == 200
    assert ops.get("/exposures")[1]["exposures"] == []
    assert ops.post("/plans", {"day": 14, "slots": 1}, "p2")[0] == 201


def test_a_stage_2_export_round_trips(service, act, ops, tmp_path):
    """A stage-2 export carries yanks, freezes and ecosystems, and imports back."""
    act.release("1.0-1", package="libq", ecosystem="crane")
    act.release("1.0-2", package="libq", ecosystem="crane")
    act.advise(package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-2"}])
    act.scan("d1", **{"crane/libq": "1.0-1"})
    act.yank("1.0-2", package="libq", ecosystem="crane")
    assert ops.post("/freezes", {"deployment_id": "d1", "from": 7, "until": 7, "day": 0},
                    "f1")[0] == 201
    document = ops.get("/_test/export")[1]
    assert document["format"] == "exposure/stage-3"

    from conftest import Service
    other = Service(tmp_path / "other")
    assert other.call("POST", "/_test/import", {}, {},
                      json.dumps(document).encode())[0] == 204
    assert other.client("ops-token").get("/summary") == ops.get("/summary")
    assert other.client("ops-token").get("/exposures") == ops.get("/exposures")
    assert other.client("ops-token").get("/deployments/d1") == ops.get("/deployments/d1")
    # the yank and the freeze survived: no plan may move to the yanked release
    assert other.client("ops-token").post("/plans", {"day": 7, "slots": 5}, "p")[1][
        "plan"]["upgrades"] == []


def test_a_stage_1_document_with_a_bad_digest_is_refused(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    document["payload"]["highest_day"] = 999
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_a_stage_1_document_missing_a_field_is_refused(service, ops, tmp_path):
    document, _ = stage1_export(tmp_path)
    del document["payload"]["deployments"]["d1"]["last_scan_day"]
    from app.state import digest
    document["digest"] = digest(document["payload"])
    status, body = service.call("POST", "/_test/import", {}, {},
                                json.dumps(document).encode())
    assert (status, body["error"]["code"]) == (422, "validation_failed")
