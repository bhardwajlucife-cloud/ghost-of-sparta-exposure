"""Exposures: episodes, fix-by days, and the views that show them."""
from __future__ import annotations

import pytest

from conftest import OPS


def rows(client, **query):
    """The exposures a caller lists."""
    status, body = client.get("/exposures", **query)
    assert status == 200, body
    return body["exposures"], body["has_more"]


def test_a_scan_opens_an_exposure(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", day=4, libz="1.0.0")
    got, more = rows(ops)
    assert more is False
    assert got == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
                    "package": "libz", "version": "1.0.0", "via": ["libz"],
                    "opened_day": 4, "fix_by": 94,
                    "exploited": False, "overdue": False}]


def test_an_advisory_can_precede_the_release(service, act, ops):
    """An advisory for a package with no release yet is accepted and opens nothing."""
    assert act.advise()[0] == 201
    assert rows(ops) == ([], False)
    act.release("1.0.0")
    act.scan("d1", libz="1.0.0")
    assert len(rows(ops)[0]) == 1


def test_publication_opens_an_exposure_for_a_scanned_deployment(service, act, ops):
    """The advisory arrives after the scan: the exposure opens on the publication's day."""
    act.release("1.0.0")
    act.scan("d1", day=2, libz="1.0.0")
    assert rows(ops) == ([], False)
    act.advise(day=6)
    got, _ = rows(ops)
    assert [(one["deployment_id"], one["opened_day"]) for one in got] == [("d1", 6)]


@pytest.mark.parametrize("severity,days", [(90, 7), (100, 7), (89, 30), (70, 30),
                                           (69, 90), (40, 90), (39, 180), (0, 180)])
def test_fix_by_follows_severity(service, act, ops, severity, days):
    act.release("1.0.0")
    act.advise(severity=severity)
    act.scan("d1", day=10, libz="1.0.0")
    assert rows(ops)[0][0]["fix_by"] == 10 + days


def test_fix_by_does_not_move_when_the_version_changes(service, act, ops):
    """A later scan that still exposes the deployment keeps the episode's fix-by day."""
    act.release("1.0.0")
    act.release("1.0.5")
    act.advise(ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    act.scan("d1", day=3, libz="1.0.0")
    act.scan("d1", day=9, libz="1.0.5")
    got, _ = rows(ops)
    assert [(one["version"], one["opened_day"], one["fix_by"]) for one in got] == \
        [("1.0.5", 3, 93)]


def test_a_close_and_reopen_is_a_new_episode(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", day=2, libz="1.0.0")
    act.scan("d1", day=5, libz="1.1.0")
    assert rows(ops) == ([], False)
    act.scan("d1", day=8, libz="1.0.0")
    got, _ = rows(ops)
    assert [(one["opened_day"], one["fix_by"]) for one in got] == [(8, 98)]


def test_a_scan_that_removes_a_package_closes_the_exposure(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    act.scan("d1", day=1)
    assert rows(ops) == ([], False)


def test_an_empty_scan_means_it_runs_nothing(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    act.scan("d1", day=1)
    status, body = ops.get("/deployments/d1")
    assert body["deployment"]["packages"] == []
    assert body["deployment"]["last_scan_day"] == 1


def test_a_deployment_never_scanned_has_no_exposures(service, act, ops):
    act.release("1.0.0")
    act.advise()
    assert rows(ops) == ([], False)
    assert ops.get("/deployments/d1")[1]["deployment"]["last_scan_day"] is None


def test_overdue_follows_the_highest_accepted_day(service, act, ops):
    act.release("1.0.0")
    act.advise(severity=95)
    act.scan("d1", day=0, libz="1.0.0")
    assert rows(ops)[0][0]["overdue"] is False
    act.release("9.9.9", day=7)
    assert rows(ops)[0][0]["overdue"] is False
    act.release("9.9.8", day=8)
    assert rows(ops)[0][0]["overdue"] is True


def test_exploited_follows_the_flag(service, act, ops):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert rows(ops)[0][0]["exploited"] is False
    act.flag(day=1)
    assert rows(ops)[0][0]["exploited"] is True


def test_exposures_sort_by_deployment_then_advisory(service, act, ops):
    for version in ("1.0.0", "1.0.1"):
        act.release(version)
    act.advise("A2")
    act.advise("A1")
    act.scan("d2", libz="1.0.0")
    act.scan("d1", libz="1.0.0")
    got, _ = rows(ops)
    assert [(one["deployment_id"], one["advisory_id"]) for one in got] == \
        [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")]


def test_a_team_sees_only_its_own(service, act, team):
    act.release("1.0.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    act.scan("d2", libz="1.0.0")
    assert [one["deployment_id"] for one in rows(team("t1"))[0]] == ["d1"]
    assert [one["deployment_id"] for one in rows(team("t2"))[0]] == ["d2"]


def test_paging_walks_the_whole_list(service, act, ops):
    act.release("1.0.0")
    for number in range(5):
        act.advise(f"A{number}")
    act.scan("d1", libz="1.0.0")
    seen, after = [], None
    while True:
        got, more = rows(ops, limit=2, **({"after": after} if after else {}))
        seen += [(one["deployment_id"], one["advisory_id"]) for one in got]
        if not more:
            break
        after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
    assert seen == [("d1", f"A{number}") for number in range(5)]


def test_after_continues_strictly_after(service, act, ops):
    act.release("1.0.0")
    for number in range(3):
        act.advise(f"A{number}")
    act.scan("d1", libz="1.0.0")
    got, _ = rows(ops, after="d1/A0")
    assert [one["advisory_id"] for one in got] == ["A1", "A2"]


@pytest.mark.parametrize("query", [{"limit": 0}, {"limit": 501}, {"limit": "x"},
                                   {"limit": -1}, {"after": "d1"}, {"after": "d1/A1/x"},
                                   {"after": ""}, {"after": "d1/"}])
def test_a_bad_query_is_422(service, ops, query):
    status, body = ops.get("/exposures", **query)
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_an_unknown_deployment_filter_is_404(service, ops):
    status, body = ops.get("/exposures", deployment_id="nope")
    assert (status, body["error"]["code"]) == (404, "not_found")


def test_limit_500_is_allowed(service, ops):
    assert ops.get("/exposures", limit=500)[0] == 200


def test_a_team_cannot_filter_by_another_teams_deployment(service, team):
    status, body = team("t2").get("/exposures", deployment_id="d1")
    assert (status, body["error"]["code"]) == (404, "not_found")


def test_a_change_does_not_move_an_open_fix_by(service, act, ops):
    act.release("1.0.0")
    act.advise(severity=95)
    act.scan("d1", day=0, libz="1.0.0")
    before = rows(ops)[0][0]["fix_by"]
    act.ops_change = None
    status, _ = service.call("POST", "/deployments/d1/changes", {},
                             {"Authorization": f"Bearer {OPS}", "Idempotency-Key": "c1"},
                             b'{"day": 2, "criticality": 5}')
    assert status == 200
    assert rows(ops)[0][0]["fix_by"] == before
