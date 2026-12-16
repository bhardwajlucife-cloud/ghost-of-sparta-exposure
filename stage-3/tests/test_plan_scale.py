"""Rule 4 at the spec's maximum data volume, and the cost of planning there.

The planner once restarted its ranked walk after every addition, which made planning
quadratic in open exposures: 27,000 exposures took 120.8 s against a 1 s budget. These
checks pin both the budget and the rule-4 behaviour at that scale.
"""
from __future__ import annotations

import time

import pytest

from app.state import State

MAX_SLOTS = 36


def loaded(deployments=300, packages=100, releases=12, advisories=300, per=30) -> State:
    """A state at the spec's stated maximum: 300 deployments, 30 packages each."""
    state = State()
    state.reset({
        "teams": [{"team_id": f"t{i:02}", "token": f"tok{i:02}"} for i in range(20)],
        "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20:02}",
                         "criticality": (i % 5) + 1, "windows": list(range(7))}
                        for i in range(deployments)],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
    for p in range(packages):
        for v in range(releases):
            state.apply_release(("wren", f"lib{p:03}"), f"1.{v}.0", 0)
    for a in range(advisories):
        state.apply_advisory({"advisory_id": f"ADV-{a:04}", "ecosystem": "wren",
                              "package": f"lib{a % packages:03}",
                              "ranges": [{"introduced": "1.0.0", "fixed": "1.8.0"}],
                              "severity": 40 + (a % 60), "likelihood": 100,
                              "published_day": 0, "exploited_day": None}, 0)
    for d in range(deployments):
        state.apply_scan(f"d{d:03}", 0, {("wren", f"lib{(d + j) % packages:03}"): "1.0.0"
                                         for j in range(per)})
    return state


@pytest.fixture(scope="module")
def big():
    """One maximum-volume state, shared: building it is the expensive part."""
    return loaded()


def test_the_state_is_at_the_stated_maximum(big):
    assert len(big.deployments) == 300
    assert sum(len(held) for held in big.exposures.values()) == 27000


def test_a_cold_maximum_volume_plan_is_well_inside_the_budget(big):
    """The regression: this took 120.8 s before the planner stopped restarting its walk."""
    started = time.monotonic()
    upgrades = big.make_plan(1, MAX_SLOTS)
    elapsed = time.monotonic() - started
    assert upgrades, "a maximum-volume day must plan something"
    assert elapsed < 1.0, f"a cold maximum-volume plan took {elapsed:.3f}s"


def test_repeated_maximum_volume_plans_stay_inside_the_budget(big):
    """Later days reuse the same state, so a warm plan must not be slower than a cold one."""
    times = []
    for day in range(2, 8):
        started = time.monotonic()
        upgrades = big.make_plan(day, MAX_SLOTS)
        times.append(time.monotonic() - started)
        big.apply_plan(day, MAX_SLOTS, upgrades)
    assert max(times) < 1.0, f"a warm maximum-volume plan took {max(times):.3f}s"


def test_a_maximum_volume_plan_respects_the_slot_budget(big):
    """Rule 3's slot bound still holds at scale, counted across the whole plan."""
    upgrades = big.make_plan(9, MAX_SLOTS)
    groups = {(u["ecosystem"], u["package"], big.at((u["ecosystem"], u["package"]),
                                                    u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    plain = sum(1 for u in upgrades if u["ecosystem"] == "plain")
    assert len(groups) + plain <= MAX_SLOTS


def test_a_maximum_volume_plan_is_rule_4_maximal(big):
    """With slots left over, no deployment may keep a legal closing set."""
    upgrades = big.make_plan(16, MAX_SLOTS)
    groups = {(u["ecosystem"], u["package"], big.at((u["ecosystem"], u["package"]),
                                                    u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    plain = sum(1 for u in upgrades if u["ecosystem"] == "plain")
    if len(groups) + plain >= MAX_SLOTS:
        pytest.skip("the budget is full, so rule 4 asks for nothing more")
    chosen = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in upgrades}
    from app.planner import Planner
    planner = Planner(big)
    for deployment_id, held in big.exposures.items():
        for advisory_id, episode in held.items():
            key = (episode["ecosystem"], episode["package"])
            if (deployment_id, key[0], key[1]) in chosen:
                continue
            found = planner.add_one(deployment_id, advisory_id, key, MAX_SLOTS)
            assert found is None, (
                f"{deployment_id} {key} could still be closed by {found} with slots left")


def test_a_thousand_slot_maximum_volume_plan_is_inside_the_budget(big):
    """`slots` may be as high as 1,000 (§10), so the budget must hold there too.

    A larger budget means more upgrades are taken, so this is the widest plan the
    contract allows at the largest data volume.
    """
    started = time.monotonic()
    upgrades = big.make_plan(23, 1000)
    elapsed = time.monotonic() - started
    assert upgrades
    assert elapsed < 1.0, f"a 1,000-slot maximum-volume plan took {elapsed:.3f}s"


def test_a_thousand_slot_plan_still_respects_the_slot_bound(big):
    """Rule 3's slot bound holds at the widest budget as well."""
    upgrades = big.make_plan(24, 1000)
    groups = {(u["ecosystem"], u["package"], big.at((u["ecosystem"], u["package"]),
                                                    u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    plain = sum(1 for u in upgrades if u["ecosystem"] == "plain")
    assert len(groups) + plain <= 1000
