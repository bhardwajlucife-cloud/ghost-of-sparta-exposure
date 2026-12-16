"""Stage 3: requirements, `via`, atomic planning and reading the past.

Focused checks for the edges the shipped sample does not reach. Every case here was
verified against the running service; the shipped harness remains the authority.
"""
from __future__ import annotations

import json

import pytest

from conftest import Service
from app.state import digest


def wren(act, package, version, *requires, day=0):
    """A wren release; `requires` are (package, introduced, fixed)."""
    return act.release(version, day=day, package=package, ecosystem="wren",
                       requires=[{"package": p, "range": {"introduced": i, "fixed": f}}
                                 for p, i, f in requires])


def scan(act, deployment_id, day=0, **running):
    return act.scan(deployment_id, day=day, **{f"wren/{k}": v for k, v in running.items()})


def rows(client, **query):
    status, body = client.get("/exposures", **query)
    assert status == 200, body
    return body["exposures"], body["has_more"]


# ---- requirements ---------------------------------------------------------------------

def test_a_release_always_shows_requires(service, act, feed):
    assert wren(act, "libz", "1.0.0")[0] == 201
    status, body = feed.post("/releases", {"ecosystem": "wren", "package": "api",
                                           "version": "1.0.0", "day": 0}, service.key())
    assert status == 201 and body["release"]["requires"] == []


@pytest.mark.parametrize("requires", [
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}] * 2,
    [{"package": "api", "range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}, "x": 1}],
    [{"package": "libz", "range": {"introduced": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}] * 11,
    [{"package": "Libz", "range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],
    "not a list",
])
def test_a_malformed_requirement_is_refused(service, feed, requires):
    status, body = feed.post("/releases", {"ecosystem": "wren", "package": "api",
                                           "version": "1.0.0", "day": 0,
                                           "requires": requires}, service.key())
    assert status == 422 and body["error"]["code"] == "validation_failed"


def test_a_requirement_may_name_an_unreleased_package(service, act):
    assert wren(act, "api", "1.0.0", ("libz", "1.0.0", "2.0.0"))[0] == 201


def test_requirements_resolve_through_an_equivalent_spelling(service, act):
    """A scan writes `1.0.0+b1`; the release that requires it is found all the same."""
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert wren(act, "api", "1.0.0", ("libz", "1.0.0", "2.0.0"))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", libz="1.0.0+b1")[0] == 200
    assert rows(service.client("ops-token"))[0][0]["via"] == ["api"]


# ---- via ------------------------------------------------------------------------------

def test_via_is_empty_when_no_top_level_package_reaches(service, act):
    """`a` requires `b`, `b` requires `a`: neither is top-level, so neither reaches libz."""
    assert wren(act, "a", "1.0.0", ("b", None, None))[0] == 201
    assert wren(act, "b", "1.0.0", ("a", None, None))[0] == 201
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", a="1.0.0", b="1.0.0", libz="1.0.0")[0] == 200
    assert rows(service.client("ops-token"))[0][0]["via"] == ["libz"]


def test_via_includes_the_package_itself_when_top_level(service, act):
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", libz="1.0.0")[0] == 200
    assert rows(service.client("ops-token"))[0][0]["via"] == ["libz"]


def test_via_is_sorted_and_deduplicated(service, act):
    assert wren(act, "libz", "1.0.0")[0] == 201
    for client in ("api", "worker", "cli"):
        assert wren(act, client, "1.0.0", ("libz", None, None))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", worker="1.0.0", cli="1.0.0", libz="1.0.0")[0] == 200
    assert rows(service.client("ops-token"))[0][0]["via"] == ["api", "cli", "worker"]


def test_a_requirement_that_does_not_hold_still_makes_a_package_non_top_level(service, act):
    """`api` requires `libz` below `1.0.0`, which the deployment breaks; `libz` is still
    not top-level, so `api` is the only thing that reaches it."""
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert wren(act, "api", "1.0.0", ("libz", None, "1.0.0"))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", libz="1.0.0")[0] == 200
    assert rows(service.client("ops-token"))[0][0]["via"] == ["api"]


# ---- atomic planning ------------------------------------------------------------------

def bundle_fleet(service, act):
    """The spec's example: libz, api and worker at 1.0.0, both clients pinning libz."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert wren(act, "libz", version)[0] == 201
    assert wren(act, "api", "1.0.0", ("libz", None, "1.1.0"))[0] == 201
    assert wren(act, "api", "2.0.0", ("libz", "1.1.0", None))[0] == 201
    assert wren(act, "worker", "1.0.0", ("libz", None, "1.1.0"))[0] == 201
    assert wren(act, "worker", "2.0.0", ("libz", "1.1.0", "2.0.0"))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", worker="1.0.0", libz="1.0.0")[0] == 200


def test_three_slots_close_the_exposure_with_a_bundle(service, act):
    bundle_fleet(service, act)
    status, body = act.plan(0, 3)
    assert status == 201
    got = {(u["package"], u["version"]) for u in body["plan"]["upgrades"]}
    assert got == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}


def test_two_slots_leave_the_exposure_open(service, act):
    bundle_fleet(service, act)
    status, body = act.plan(0, 2)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_a_single_upgrade_that_breaks_a_requirement_is_not_taken(service, act):
    """libz 2.0.0 closes the advisory but breaks worker's range, so the plan takes 1.1.0."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert wren(act, "libz", version)[0] == 201
    assert wren(act, "worker", "1.0.0", ("libz", "1.1.0", "2.0.0"))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d3", worker="1.0.0", libz="1.0.0")[0] == 200
    status, body = act.plan(0, 1)
    assert status == 201
    assert [(u["package"], u["version"]) for u in body["plan"]["upgrades"]] == [("libz", "1.1.0")]


def test_an_unrelated_broken_requirement_does_not_block_an_upgrade(service, act):
    """`cli` requires `libq` at a version the deployment does not run; upgrading `libz`
    touches neither, so it is allowed."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert wren(act, "libq", "1.0.0")[0] == 201
    assert wren(act, "cli", "1.0.0", ("libq", "2.0.0", None))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d3", cli="1.0.0", libq="1.0.0", libz="1.0.0")[0] == 200
    status, body = act.plan(0, 1)
    assert status == 201
    assert [(u["package"], u["version"]) for u in body["plan"]["upgrades"]] == [("libz", "1.1.0")]


def test_a_missing_required_package_blocks_the_upgrade(service, act):
    """`api 2.0.0` requires `libq`, which the deployment does not run at all."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert wren(act, "api", "1.0.0")[0] == 201
    assert wren(act, "api", "2.0.0", ("libq", None, None))[0] == 201
    assert act.advise(ecosystem="wren", package="api",
                      ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", libz="1.0.0")[0] == 200
    status, body = act.plan(0, 1)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_a_yanked_target_is_not_used_to_mend_a_requirement(service, act):
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert wren(act, "libz", version)[0] == 201
    assert wren(act, "api", "1.0.0", ("libz", None, "1.1.0"))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d3", api="1.0.0", libz="1.0.0")[0] == 200
    assert act.yank("1.1.0", package="libz", ecosystem="wren")[0] == 200
    status, body = act.plan(0, 1)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_a_frozen_deployment_gets_no_upgrade(service, act, ops):
    bundle_fleet(service, act)
    assert ops.post("/freezes", {"deployment_id": "d3", "from": 0, "until": 0, "day": 0},
                    service.key())[0] == 201
    status, body = act.plan(0, 3)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_a_deployment_outside_its_windows_gets_no_upgrade(service, act):
    """`d1` patches on day 0 only; on day 1 it is outside its windows."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d1", libz="1.0.0")[0] == 200
    status, body = act.plan(1, 1)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_shared_slots_are_counted_across_deployments(service, act):
    """Two deployments moving `wren libz` to the same version take one slot together."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d2", libz="1.0.0")[0] == 200
    assert scan(act, "d3", libz="1.0.0")[0] == 200
    status, body = act.plan(0, 1)
    assert status == 201 and len(body["plan"]["upgrades"]) == 2


def test_a_plan_does_not_change_what_a_deployment_runs(service, act):
    bundle_fleet(service, act)
    assert act.plan(0, 3)[0] == 201
    status, body = service.client("ops-token").get("/deployments/d3")
    assert status == 200
    assert {p["package"]: p["version"] for p in body["deployment"]["packages"]} == {
        "api": "1.0.0", "worker": "1.0.0", "libz": "1.0.0"}


# ---- reading the past -----------------------------------------------------------------

def history(service, act):
    """libz 1.0.0 exposed on day 0, fixed by a scan on day 2, exploited on day 3."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}], day=0)[0] == 201
    assert scan(act, "d3", day=0, libz="1.0.0")[0] == 200
    assert act.flag("A1", day=1)[0] == 200
    assert scan(act, "d3", day=2, libz="1.1.0")[0] == 200


def test_the_past_shows_the_version_it_ran_then(service, act):
    history(service, act)
    ops = service.client("ops-token")
    assert [(e["version"], e["via"]) for e in rows(ops, as_of=1)[0]] == [("1.0.0", ["libz"])]
    assert rows(ops)[0] == []


def test_the_past_keeps_the_original_opened_day_and_fix_by(service, act):
    history(service, act)
    past = rows(service.client("ops-token"), as_of=1)[0][0]
    assert (past["opened_day"], past["fix_by"]) == (0, 90)


def test_exploited_and_overdue_are_worked_out_at_as_of(service, act):
    history(service, act)
    ops = service.client("ops-token")
    assert rows(ops, as_of=0)[0][0]["exploited"] is False
    assert rows(ops, as_of=1)[0][0]["exploited"] is True


def test_a_reopened_exposure_is_a_new_episode(service, act):
    """Open on day 0, closed on day 2, open again on day 4: two episodes, two opened days."""
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}], day=0)[0] == 201
    assert scan(act, "d3", day=0, libz="1.0.0")[0] == 200
    assert scan(act, "d3", day=2, libz="1.1.0")[0] == 200
    assert scan(act, "d3", day=4, libz="1.0.0")[0] == 200
    ops = service.client("ops-token")
    assert rows(ops, as_of=1)[0][0]["opened_day"] == 0
    assert rows(ops, as_of=3)[0] == []
    assert rows(ops, as_of=4)[0][0]["opened_day"] == 4


def test_the_past_summary_uses_that_days_weights(service, act):
    history(service, act)
    status, body = service.client("ops-token").get("/summary", as_of=1)
    assert status == 200
    assert body == {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                    "risk": 1 * 50 * 10}


def test_the_past_deployment_shows_its_settings_then(service, act, ops):
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert scan(act, "d3", day=0, libz="1.0.0")[0] == 200
    assert ops.post("/deployments/d3/changes", {"criticality": 4, "day": 2},
                    service.key())[0] == 200
    status, body = ops.get("/deployments/d3", as_of=1)
    assert status == 200
    assert body["deployment"]["criticality"] == 1
    assert body["deployment"]["last_scan_day"] == 0
    assert ops.get("/deployments/d3")[1]["deployment"]["criticality"] == 4


def test_a_deployment_with_no_scan_yet_reads_null(service, ops):
    status, body = ops.get("/deployments/d3", as_of=0)
    assert status == 200
    assert body["deployment"]["last_scan_day"] is None and body["deployment"]["packages"] == []


@pytest.mark.parametrize("value", ["-1", "1.5", "abc", "true", "", " 1", "1e3"])
def test_a_malformed_as_of_is_refused(service, ops, value):
    status, body = ops.get("/summary", as_of=value)
    assert status == 422 and body["error"]["code"] == "validation_failed"


def test_a_future_as_of_is_refused(service, ops):
    assert ops.get("/summary", as_of=1)[0] == 422


def test_as_of_is_checked_after_limit_and_after(service, ops):
    """A bad `limit` wins over a bad `as_of`, and a bad `after` over a bad `as_of`."""
    assert ops.get("/exposures", limit=0, as_of=99)[0] == 422
    assert ops.get("/exposures", after="nope", as_of=99)[0] == 422
    assert ops.get("/exposures", as_of=99)[0] == 422


def test_a_deployment_read_takes_only_as_of(service, ops):
    assert ops.get("/deployments/d3", bogus=1)[0] == 422
    assert ops.get("/deployments/d3", as_of=0)[0] == 200


def test_the_past_respects_team_visibility(service, act, team):
    history(service, act)
    assert rows(team("t1"), as_of=1)[0] != []
    assert rows(team("t2"), as_of=1)[0] == []


def test_the_past_pages_like_the_present(service, act, ops):
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    for advisory in ("A1", "A2", "A3"):
        assert act.advise(advisory, ecosystem="wren", package="libz",
                          ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d3", day=0, libz="1.0.0")[0] == 200
    first, more = rows(ops, as_of=0, limit=2)
    assert len(first) == 2 and more is True
    rest, more = rows(ops, as_of=0, limit=2,
                      after=f"{first[-1]['deployment_id']}/{first[-1]['advisory_id']}")
    assert len(rest) == 1 and more is False


# ---- imports --------------------------------------------------------------------------

def as_stage2(document):
    """The same state written as a stage-2 document: no requirements, no history."""
    payload = json.loads(json.dumps(document["payload"]))
    for release in payload["releases"]:
        release.pop("requires", None)
    for name in ("episodes", "scan_history", "change_history", "as_of_floor"):
        payload.pop(name, None)
    return {"format": "exposure/stage-2", "version": 2, "payload": payload,
            "digest": digest(payload)}


def test_a_stage_2_export_imports_and_sets_the_as_of_floor(service, act, ops, tmp_path):
    for version in ("1.0.0", "1.1.0"):
        assert wren(act, "libz", version)[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}], day=5)[0] == 201
    assert scan(act, "d3", day=5, libz="1.0.0")[0] == 200
    stage2 = as_stage2(ops.get("/_test/export")[1])

    other = Service(tmp_path / "other")
    other.reset()
    assert other.call("POST", "/_test/import", {}, {},
                      json.dumps(stage2).encode())[0] == 204
    imported = other.client("ops-token")
    assert imported.get("/summary")[1]["day"] == 5
    assert imported.get("/summary", as_of=4)[0] == 422
    assert imported.get("/summary", as_of=5)[0] == 200
    # a stage-2 document carries no scan history, so the floor is what it can promise
    assert imported.get("/exposures", as_of=5)[0] == 200
    assert imported.get("/exposures")[1]["exposures"][0]["via"] == ["libz"]


@pytest.mark.parametrize("damage", [
    lambda p: p["releases"][0].__setitem__("requires", "nope"),
    lambda p: p["releases"][0].__setitem__("requires", [{"package": "x"}]),
    lambda p: p["releases"][0].__setitem__("requires", [{"package": "x", "range": {}}]),
    lambda p: p["episodes"].__setitem__("nope", {}),
    lambda p: p["scan_history"].__setitem__("d3", [[0, 0, {"wren/libz": "bad"}]]),
    lambda p: p["change_history"].__setitem__("d3", [[0, 0, 9, [0]]]),
    lambda p: p.__setitem__("as_of_floor", -1),
])
def test_a_damaged_stage_3_export_is_refused_atomically(service, act, ops, tmp_path, damage):
    assert wren(act, "libz", "1.0.0")[0] == 201
    document = ops.get("/_test/export")[1]
    damage(document["payload"])
    document["digest"] = digest(document["payload"])
    other = Service(tmp_path / "other")
    other.reset()
    assert other.call("POST", "/_test/import", {}, {},
                      json.dumps(document).encode())[0] == 422
    assert other.client("ops-token").get("/summary")[1]["day"] == 0


def test_requirements_and_history_survive_a_restart(service, act, ops, tmp_path):
    bundle_fleet(service, act)
    assert act.plan(0, 3)[0] == 201
    document = ops.get("/_test/export")[1]
    reopened = Service(tmp_path / "reopened")
    reopened.reset()
    assert reopened.call("POST", "/_test/import", {}, {},
                         json.dumps(document).encode())[0] == 204
    fresh = reopened.client("ops-token")
    assert fresh.get("/exposures", as_of=0)[1]["exposures"][0]["via"] == ["api", "worker"]
    assert fresh.get("/deployments/d3", as_of=0)[1]["deployment"]["last_scan_day"] == 0


# ---- rule 4 completeness (regressions) ------------------------------------------------

def many_clients(service, act, count):
    """`libz` plus `count` clients, every client pinning `libz` below `1.1.0`."""
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert wren(act, "libz", "1.1.0")[0] == 201
    names = [f"client{i}" for i in range(count)]
    for name in names:
        assert wren(act, name, "1.0.0", ("libz", None, "1.1.0"))[0] == 201
        assert wren(act, name, "2.0.0", ("libz", "1.1.0", None))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d1", libz="1.0.0", **{name: "1.0.0" for name in names})[0] == 200
    return names


def test_six_upgrades_close_an_exposure_that_five_slots_cannot(service, act):
    """The regression: a bundle of six is legal, so rule 4 forbids an empty plan at six
    slots. A fixed five-upgrade cutoff hid it."""
    names = many_clients(service, act, 5)
    assert rows(service.client("ops-token"))[0][0]["via"] == names
    status, body = act.plan(7, 6)
    assert status == 201
    got = {(u["package"], u["version"]) for u in body["plan"]["upgrades"]}
    assert got == {("libz", "1.1.0"), *{(name, "2.0.0") for name in names}}
    assert len(body["plan"]["upgrades"]) == 6


def test_five_slots_leave_the_six_upgrade_bundle_alone(service, act):
    """The same fleet with one slot fewer: no set fits, so an empty plan is correct."""
    many_clients(service, act, 5)
    status, body = act.plan(7, 5)
    assert status == 201 and body["plan"]["upgrades"] == []


def test_a_bundle_larger_than_any_fixed_cutoff_is_found(service, act):
    """Twelve clients: a thirteen-upgrade bundle, well past any constant a planner might
    hard-code. The depth bound is the deployment's package count, not a magic number."""
    names = many_clients(service, act, 12)
    status, body = act.plan(7, 13)
    assert status == 201
    assert len(body["plan"]["upgrades"]) == 13
    assert {(u["package"], u["version"]) for u in body["plan"]["upgrades"]} == {
        ("libz", "1.1.0"), *{(name, "2.0.0") for name in names}}


def test_the_bundle_search_stays_within_the_plan_budget(service, act):
    """A wide graph must not spend the request budget: the search is memoised and pruned."""
    import time
    many_clients(service, act, 20)
    started = time.monotonic()
    status, body = act.plan(7, 21)
    elapsed = time.monotonic() - started
    assert status == 201 and len(body["plan"]["upgrades"]) == 21
    assert elapsed < 1.0, f"planning took {elapsed:.3f}s"


def test_an_exhausted_node_budget_still_returns_a_legal_closing_set(service, act, monkeypatch):
    """The node budget bounds minimality, never legality.

    With the budget squeezed to one node the minimality search gives up, and the
    fallback depth-first search must still return a set that closes the exposure and
    satisfies rule 3 -- so rule 4 holds either way. Only "fewest upgrades" may be lost.
    """
    from app import planner as planner_module
    names = many_clients(service, act, 5)
    monkeypatch.setattr(planner_module, "NODE_BUDGET", 1)
    status, body = act.plan(7, 6)
    assert status == 201
    got = {(u["package"], u["version"]) for u in body["plan"]["upgrades"]}
    assert got == {("libz", "1.1.0"), *{(name, "2.0.0") for name in names}}


def test_the_node_budget_does_not_change_the_ordinary_result(service, act, monkeypatch):
    """A generous budget and a squeezed one agree on a small fleet: the fallback is a
    safety net, not a different policy."""
    from app import planner as planner_module
    bundle_fleet(service, act)
    monkeypatch.setattr(planner_module, "NODE_BUDGET", 1)
    status, body = act.plan(0, 3)
    assert status == 201
    assert {(u["package"], u["version"]) for u in body["plan"]["upgrades"]} == {
        ("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}


def test_a_cycle_does_not_trap_the_bundle_search(service, act):
    """`a` and `b` require each other; the search must terminate and still plan."""
    assert wren(act, "libz", "1.0.0")[0] == 201
    assert wren(act, "libz", "1.1.0")[0] == 201
    assert wren(act, "a", "1.0.0", ("b", None, None), ("libz", None, "1.1.0"))[0] == 201
    assert wren(act, "b", "1.0.0", ("a", None, None))[0] == 201
    assert wren(act, "a", "2.0.0", ("b", None, None), ("libz", "1.1.0", None))[0] == 201
    assert act.advise(ecosystem="wren", package="libz",
                      ranges=[{"introduced": None, "fixed": "1.1.0"}])[0] == 201
    assert scan(act, "d1", a="1.0.0", b="1.0.0", libz="1.0.0")[0] == 200
    status, body = act.plan(7, 2)
    assert status == 201
    assert {(u["package"], u["version"]) for u in body["plan"]["upgrades"]} == {
        ("libz", "1.1.0"), ("a", "2.0.0")}


# ---- malformed requirement entries (regressions) --------------------------------------

@pytest.mark.parametrize("requires", [
    [{"package": "libz"}],                                        # no range
    [{"range": {"introduced": None, "fixed": None}}],             # no package
    ["libz"],                                                     # not an object
    [None],
    [{"package": "libz", "range": "x"}],                          # range not an object
    [{"package": "libz", "range": {"introduced": "1.0.0"}}],      # range missing fixed
    [{"package": "libz", "range": {"fixed": "2.0.0"}}],           # range missing introduced
])
def test_a_requirement_missing_a_field_is_422_not_500(service, feed, ops, requires):
    """A missing field is a validation failure, never a KeyError: no 5xx, no mutation."""
    status, body = feed.post("/releases", {"ecosystem": "wren", "package": "api",
                                           "version": "1.0.0", "day": 0,
                                           "requires": requires}, service.key())
    assert status == 422, body
    assert body["error"]["code"] == "validation_failed"
    assert ops.get("/_test/export")[1]["payload"]["releases"] == []


def test_the_exact_missing_range_request_from_the_report(service, feed, ops):
    """The reported request: `requires: [{"package": "libz"}]` must be 422, not 500."""
    status, body = feed.post("/releases", {"ecosystem": "wren", "package": "api",
                                           "version": "1.0.0", "day": 0,
                                           "requires": [{"package": "libz"}]},
                             "missing-range")
    assert status == 422 and body["error"]["code"] == "validation_failed"
    assert "KeyError" not in json.dumps(body)
    assert ops.get("/_test/export")[1]["payload"]["releases"] == []


@pytest.mark.parametrize("requires", [
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None}, "y": 1}],
    [{"package": 5, "range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": 5}],
    [{"package": "libz", "range": {"introduced": 5, "fixed": None}}],
    {"package": "libz"},
    None,
])
def test_a_wrong_type_or_unknown_nested_field_is_422_not_500(service, feed, ops, requires):
    """Every malformed shape on the requirement path is a refusal, never a 5xx."""
    status, body = feed.post("/releases", {"ecosystem": "wren", "package": "api",
                                           "version": "1.0.0", "day": 0,
                                           "requires": requires}, service.key())
    assert status == 422, body
    assert body["error"]["code"] == "validation_failed"
    assert ops.get("/_test/export")[1]["payload"]["releases"] == []


def test_a_refused_requirement_leaves_state_unchanged_and_retries_identically(service, feed, ops):
    """A body refusal happens before the key is consulted (§4), so it is not cached; the
    same request repeated answers the same refusal and still changes nothing."""
    body = {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz"}]}
    first = feed.post("/releases", body, "retry-key")
    again = feed.post("/releases", body, "retry-key")
    assert first[0] == again[0] == 422
    assert first[1] == again[1]
    assert ops.get("/_test/export")[1]["payload"]["releases"] == []


def test_a_refusal_after_body_validation_is_cached_and_replayed(service, feed, ops):
    """`already_released` is raised after the body is valid, so its 409 is cached: the same
    key replays it, and the same key with a different body is a reuse."""
    assert feed.post("/releases", {"ecosystem": "wren", "package": "z", "version": "1.0.0",
                                   "day": 0}, "k1")[0] == 201
    first = feed.post("/releases", {"ecosystem": "wren", "package": "z", "version": "1.0.0",
                                    "day": 0}, "k2")
    assert first[0] == 409 and first[1]["error"]["code"] == "already_released"
    again = feed.post("/releases", {"ecosystem": "wren", "package": "z", "version": "1.0.0",
                                    "day": 0}, "k2")
    assert again[0] == 409 and again[1] == first[1]
    reuse = feed.post("/releases", {"ecosystem": "wren", "package": "z", "version": "2.0.0",
                                    "day": 0}, "k2")
    assert reuse[0] == 409 and reuse[1]["error"]["code"] == "idempotency_key_reuse"


# ---- check order: permission and path ids before the body (§4) -------------------------

MALFORMED = b"{"


@pytest.mark.parametrize("path,body", [
    ("/releases", MALFORMED),
    ("/advisories", MALFORMED),
    ("/yanks", MALFORMED),
    ("/plans", MALFORMED),
    ("/tokens", MALFORMED),
    ("/deployments/nope/scans", MALFORMED),
    ("/deployments/nope/changes", MALFORMED),
    ("/advisories/nope/exploited", MALFORMED),
])
def test_a_malformed_body_does_not_preempt_permission(service, team, path, body):
    """A team may not make any of these calls, so 403 comes before the body (§4)."""
    status, answer = team("t1").service.call(
        "POST", path, {}, {"Authorization": "Bearer team-token-t1",
                           "Idempotency-Key": "precedence"}, body)
    assert status == 403, answer
    assert answer["error"]["code"] == "forbidden"


@pytest.mark.parametrize("path,token", [
    ("/deployments/nope/scans", "scanner-token"),
    ("/deployments/nope/changes", "ops-token"),
    ("/advisories/nope/exploited", "feed-token"),
])
def test_a_malformed_body_does_not_preempt_an_unknown_path_id(service, path, token):
    """The caller may make the call, but the id is unknown: 404 comes before the body."""
    status, answer = service.call(
        "POST", path, {}, {"Authorization": f"Bearer {token}",
                           "Idempotency-Key": "precedence"}, MALFORMED)
    assert status == 404, answer
    assert answer["error"]["code"] == "not_found"


def test_an_unknown_token_still_wins_over_a_malformed_body(service):
    """401 is checked before everything else (§4)."""
    status, answer = service.call("POST", "/releases", {},
                                  {"Authorization": "Bearer nope",
                                   "Idempotency-Key": "k"}, MALFORMED)
    assert status == 401 and answer["error"]["code"] == "unauthenticated"


@pytest.mark.parametrize("path,token", [
    ("/releases", "feed-token"),
    ("/advisories", "feed-token"),
    ("/yanks", "feed-token"),
    ("/plans", "ops-token"),
    ("/tokens", "ops-token"),
    ("/freezes", "team-token-t1"),          # a team may freeze its own deployments
    ("/deployments/d1/scans", "scanner-token"),
    ("/deployments/d1/changes", "ops-token"),
])
def test_a_permitted_caller_with_a_malformed_body_gets_422(service, path, token):
    """Once permission and the path id pass, the body is checked and refused."""
    status, answer = service.call("POST", path, {},
                                  {"Authorization": f"Bearer {token}",
                                   "Idempotency-Key": "k"}, MALFORMED)
    assert status == 422, answer
    assert answer["error"]["code"] == "validation_failed"


def test_a_body_named_deployment_is_checked_after_the_body(service):
    """`/freezes` names its deployment in the body, not the path, so §4's order puts body
    validation before the ownership check: a malformed body is 422 even for another team's
    deployment. Once the body is valid, the ownership check gives 404."""
    other = service.call("POST", "/freezes", {},
                         {"Authorization": "Bearer team-token-t2",
                          "Idempotency-Key": "p"}, b"{")
    assert other[0] == 422 and other[1]["error"]["code"] == "validation_failed"
    valid = service.call("POST", "/freezes", {},
                         {"Authorization": "Bearer team-token-t2",
                          "Idempotency-Key": "p2"},
                         json.dumps({"deployment_id": "d1", "from": 0, "until": 0,
                                     "day": 0}).encode())
    assert valid[0] == 404 and valid[1]["error"]["code"] == "not_found"


def test_a_path_named_deployment_is_checked_before_the_body(service):
    """`/deployments/{id}/changes` names its deployment in the path, so an unknown id is 404
    before the body is looked at."""
    status, answer = service.call("POST", "/deployments/nope/changes", {},
                                  {"Authorization": "Bearer ops-token",
                                   "Idempotency-Key": "p"}, b"{")
    assert status == 404 and answer["error"]["code"] == "not_found"
