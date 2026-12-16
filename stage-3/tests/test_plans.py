"""Plans: rules 3 and 4 of §1, and the starting policy of §14."""
from __future__ import annotations

import pytest


def upgrades(answer):
    """The upgrades of a plan response."""
    status, body = answer
    assert status == 201, body
    return [(one["deployment_id"], one["package"], one["version"])
            for one in body["plan"]["upgrades"]]


def test_a_plan_echoes_its_day_and_slots(service, ops):
    status, body = ops.post("/plans", {"day": 3, "slots": 7}, "p1")
    assert status == 201
    assert body["plan"] == {"day": 3, "slots": 7, "upgrades": []}


def test_a_plan_changes_nothing_a_deployment_runs(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=1)) == [("d1", "libz", "1.1.0")]
    assert ops.get("/deployments/d1")[1]["deployment"]["packages"] == \
        [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_one_plan_per_day(service, act, ops):
    assert act.plan(day=2)[0] == 201
    status, body = ops.post("/plans", {"day": 2, "slots": 1}, "other")
    assert (status, body["error"]["code"]) == (409, "already_planned")


def test_a_deployment_outside_its_windows_is_not_planned(service, act):
    """`d1` patches on day 0 only, so day 1 has no legal upgrade for it."""
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(day=1, slots=5)) == []
    assert upgrades(act.plan(day=7, slots=5)) == [("d1", "libz", "1.1.0")]


def test_a_package_it_does_not_run_is_not_planned(service, act):
    act.release("1.0.0", package="libq")
    act.release("1.1.0", package="libq")
    act.advise(package="libq", ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.scan("d1")
    assert upgrades(act.plan(slots=5)) == []


def test_only_a_newer_released_version_is_a_target(service, act):
    """The only release that closes the exposure is older than what runs: no upgrade."""
    act.release("1.0.0")
    act.release("2.0.0")
    act.advise(ranges=[{"introduced": "1.0.0", "fixed": "1.5.0"}])
    act.scan("d1", libz="2.0.0")
    assert upgrades(act.plan(slots=5)) == []


def test_the_oldest_closing_version_is_chosen(service, act):
    act.release("1.0.0")
    for version in ("1.5.0", "1.2.0", "1.9.0"):
        act.release(version)
    act.advise(ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=5)) == [("d1", "libz", "1.2.0")]


def test_at_most_one_upgrade_per_deployment_and_package(service, act):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise("A1", ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.advise("A2", ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=5)) == [("d1", "libz", "1.1.0")]


def test_slots_cap_the_plan(service, act):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    for deployment_id in ("d1", "d2", "d3"):
        act.scan(deployment_id, libz="1.0.0")
    assert len(upgrades(act.plan(slots=2))) == 2
    assert upgrades(act.plan(day=1, slots=0)) == []


def test_rule_4_fills_the_slots_with_closing_upgrades(service, act):
    """Fewer than `slots` only when nothing left would close an exposure."""
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    for deployment_id in ("d1", "d2", "d3"):
        act.scan(deployment_id, libz="1.0.0")
    got = upgrades(act.plan(slots=10))
    assert sorted(got) == [("d1", "libz", "1.1.0"), ("d2", "libz", "1.1.0"),
                           ("d3", "libz", "1.1.0")]


def test_a_higher_weight_is_planned_first(service, act):
    """`d2` has criticality 5 and `d1` 3, so `d2` takes the single slot."""
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libz="1.0.0")
    assert upgrades(act.plan(slots=1)) == [("d2", "libz", "1.1.0")]


def test_a_tie_breaks_on_deployment_then_advisory(service, act):
    """Equal weights: the lower deployment_id wins the single slot."""
    service.reset({"teams": [{"team_id": "t1", "token": "team-token-t1"}],
                   "deployments": [{"deployment_id": d, "team_id": "t1",
                                    "criticality": 3, "windows": [0]}
                                   for d in ("d2", "d1")],
                   "feed_token": "feed-token", "scanner_token": "scanner-token",
                   "ops_token": "ops-token"})
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise("A2")
    act.advise("A1")
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libz="1.0.0")
    assert upgrades(act.plan(slots=1)) == [("d1", "libz", "1.1.0")]


def test_an_exploited_advisory_outranks_a_quiet_one(service, act):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise("A1", severity=50)
    act.advise("A2", severity=50)
    act.flag("A2", day=0)
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libz="1.0.0")
    got = upgrades(act.plan(slots=1))
    assert got == [("d2", "libz", "1.1.0")]


def test_an_overdue_exposure_outranks_a_fresh_one(service, act):
    """`d1`'s exposure is overdue by day 14 and `d2`'s is not, so `d1` takes the slot."""
    for package in ("libz", "libq"):
        act.release("1.0.0", package=package)
        act.release("1.1.0", package=package)
    act.advise("A1", severity=95, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.advise("A2", package="libq", severity=50,
               ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libq="1.0.0")
    act.release("9.9.9", day=14)
    assert upgrades(act.plan(day=14, slots=1)) == [("d1", "libz", "1.1.0")]


def test_a_plan_uses_the_criticality_of_its_day(service, act, ops):
    """A change before the plan's day reweights it."""
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libz="1.0.0")
    status, _ = ops.post("/deployments/d1/changes", {"day": 0, "criticality": 5}, "c1")
    assert status == 200
    assert upgrades(act.plan(slots=1)) == [("d1", "libz", "1.1.0")]


def test_a_plan_uses_the_windows_of_its_day(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    status, _ = ops.post("/deployments/d1/changes", {"day": 1, "windows": [1]}, "c1")
    assert status == 200
    assert upgrades(act.plan(day=1, slots=5)) == [("d1", "libz", "1.1.0")]


def test_a_plan_never_names_an_unreleased_version(service, act):
    act.release("1.0.0")
    act.advise(ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=5)) == []


def test_a_range_with_no_fixed_version_is_never_closed(service, act):
    act.release("1.0.0")
    act.release("9.9.9")
    act.advise(ranges=[{"introduced": "1.0.0", "fixed": None}])
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=5)) == []


def test_a_range_with_no_introduced_version(service, act):
    act.release("1.0.0")
    act.release("2.0.0")
    act.advise(ranges=[{"introduced": None, "fixed": "2.0.0"}])
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=5)) == [("d1", "libz", "2.0.0")]


def test_a_plan_is_idempotent_per_day(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    first = ops.post("/plans", {"day": 0, "slots": 1}, "same")
    assert upgrades(first) == [("d1", "libz", "1.1.0")]
    assert ops.post("/plans", {"day": 0, "slots": 1}, "same") == first


@pytest.mark.parametrize("slots", [-1, 1001, True, "1", 1.5, None])
def test_a_bad_slots_is_422(service, ops, slots):
    status, body = ops.post("/plans", {"day": 0, "slots": slots}, "p")
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_slots_1000_is_allowed(service, ops):
    assert ops.post("/plans", {"day": 0, "slots": 1000}, "p")[0] == 201
