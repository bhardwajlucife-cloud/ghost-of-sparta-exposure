"""Stage 2: ecosystems, version orders, yanks, freezes and slot-maximal plans."""
from __future__ import annotations

import pytest

from app import versions


def code(answer):
    """The `error.code` of a refusal."""
    status, body = answer
    return status, body["error"]["code"]


def upgrades(answer):
    """The upgrades of a plan response, as (deployment, ecosystem, package, version)."""
    status, body = answer
    assert status == 201, body
    return [(one["deployment_id"], one["ecosystem"], one["package"], one["version"])
            for one in body["plan"]["upgrades"]]


# ---- version grammars and orders ---------------------------------------------------------

@pytest.mark.parametrize("ecosystem,text", [
    ("plain", "1.2.3"), ("plain", "0.0.0"),
    ("wren", "1.4.0"), ("wren", "1.4.0-rc.2"), ("wren", "1.4.0+exp.7"),
    ("wren", "1.4.0-rc.2+exp.7"), ("wren", "1.0.0-1"), ("wren", "1.0.0-a-b"),
    ("heron", "2.0"), ("heron", "1.4.2"), ("heron", "1!0.3"), ("heron", "2.0rc1"),
    ("heron", "2.0.post3"), ("heron", "3.1.dev0"), ("heron", "1.2.3.4.5"),
    ("crane", "1.2"), ("crane", "1.2-3"), ("crane", "2:0.9~rc1-1"),
    ("crane", "1.10+dfsg.1"), ("crane", "1.0-0"), ("crane", "0:1.0"),
])
def test_a_version_of_its_ecosystem_is_accepted(ecosystem, text):
    assert versions.order(ecosystem, text) is not None


@pytest.mark.parametrize("ecosystem,text", [
    ("plain", "1.2"), ("plain", "01.2.3"), ("plain", "1.2.3-rc1"),
    ("wren", "1.2"), ("wren", "1.2.3-"), ("wren", "1.2.3-rc..1"), ("wren", "1.2.3-rc_1"),
    ("wren", "1.2.3-01"),
    ("heron", "2.0.0.0.0.0"), ("heron", "2.0-rc1"), ("heron", "2.0rc"),
    ("heron", "2.0.post"), ("heron", "v2.0"),
    ("crane", "a1.0"), ("crane", "1.0-"), ("crane", "1.0_1"), ("crane", "1.0-1234567890"),
])
def test_text_that_is_not_a_version_is_refused(ecosystem, text):
    with pytest.raises(ValueError):
        versions.order(ecosystem, text)


@pytest.mark.parametrize("ecosystem,text", [
    ("plain", "1.2.3" + "0" * 60), ("wren", "1.0.0-" + "a" * 60), ("heron", "1" * 65),
    ("crane", "1." + "0" * 63),
])
def test_a_version_longer_than_64_characters_is_refused(ecosystem, text):
    assert len(text) > 64
    with pytest.raises(ValueError):
        versions.order(ecosystem, text)


@pytest.mark.parametrize("ecosystem,older,newer", [
    ("plain", "1.9.0", "1.10.0"),
    ("wren", "1.0.0-alpha", "1.0.0-alpha.1"),
    ("wren", "1.0.0-alpha.beta", "1.0.0-alpha.1"),
    ("wren", "1.0.0-beta.2", "1.0.0-beta.11"),
    ("wren", "1.0.0-rc.1", "1.0.0"),
    ("wren", "1.0.0-a", "1.0.0-1"),
    ("heron", "1.0.dev1", "1.0a1"),
    ("heron", "1.0a1", "1.0b1"),
    ("heron", "1.0b1", "1.0rc1"),
    ("heron", "1.0rc1", "1.0"),
    ("heron", "1.0", "1.0.post1"),
    ("heron", "1.0", "1.0.0.1"),
    ("heron", "9.0", "1!0.1"),
    ("crane", "1.0~rc1-1", "1.0-1"),
    ("crane", "1.0-1", "1.0-2"),
    ("crane", "1.0-1", "1.0.1-1"),
    ("crane", "1.0-1", "1.0a-1"),
    ("crane", "1.0-1", "1.0+dfsg1-1"),
    ("crane", "1.0-1", "1:0.1-1"),
])
def test_versions_order_in_their_ecosystem(ecosystem, older, newer):
    assert versions.order(ecosystem, older) < versions.order(ecosystem, newer)


@pytest.mark.parametrize("ecosystem,a,b", [
    ("heron", "2.0", "2.0.0"), ("heron", "2.0", "2.0.0.0"),
    ("heron", "1.0", "0!1.0"), ("heron", "2.0", "2.0.0.0.0"),
    ("crane", "1.0", "1.0-0"), ("crane", "1.0", "0:1.0"),
    ("crane", "1.0-1", "1.0-01"), ("crane", "1.0", "1.00"),
    ("wren", "1.0.0", "1.0.0+build.1"), ("wren", "1.0.0-rc.1", "1.0.0-rc.1+x"),
])
def test_two_spellings_of_one_version_are_the_same(ecosystem, a, b):
    assert versions.same(ecosystem, a, b)


# ---- ecosystems in the API ---------------------------------------------------------------

def test_a_package_is_its_ecosystem_and_its_name(service, act, ops):
    act.release("1.0.0", package="libz", ecosystem="wren")
    act.release("1.0.0", package="libz")
    act.scan("d1", **{"wren/libz": "1.0.0", "plain/libz": "1.0.0"})
    got = ops.get("/deployments/d1")[1]["deployment"]["packages"]
    assert got == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                   {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]


def test_an_omitted_ecosystem_is_plain(service, act, ops):
    assert act.release("1.0.0")[1]["release"]["ecosystem"] == "plain"
    assert act.advise()[1]["advisory"]["ecosystem"] == "plain"


@pytest.mark.parametrize("ecosystem", ["pip", "PLAIN", "", "Wren", 1, True])
def test_an_unknown_ecosystem_is_422(service, act, ecosystem):
    assert code(act.release("1.0.0", ecosystem=ecosystem)) == (422, "validation_failed")


def test_a_scan_may_list_one_name_in_two_ecosystems(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    act.release("1.0.0", package="libz")
    assert act.scan("d1", **{"wren/libz": "1.0.0", "plain/libz": "1.0.0"})[0] == 200


def test_a_scan_may_not_list_one_package_twice(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    status, body = service.call(
        "POST", "/deployments/d1/scans", {},
        {"Authorization": "Bearer scanner-token", "Idempotency-Key": "dup"},
        b'{"day":0,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},'
        b'{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}')
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_a_release_in_one_ecosystem_does_not_release_another(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    assert code(act.scan("d1", **{"plain/libz": "1.0.0"})) == (409, "unknown_release")


def test_a_version_of_the_wrong_ecosystem_is_422(service, act):
    assert code(act.release("1.2", package="libz", ecosystem="plain")) == \
        (422, "validation_failed")
    assert code(act.release("1.2.3-rc1", package="libz", ecosystem="heron")) == \
        (422, "validation_failed")


def test_a_range_bound_is_in_the_advisorys_ecosystem(service, act):
    assert code(act.advise(ecosystem="plain",
                           ranges=[{"introduced": None, "fixed": "1.2"}])) == \
        (422, "validation_failed")


def test_the_exposures_ecosystem_filter(service, act, ops):
    act.release("1.0.0", package="libz", ecosystem="wren")
    act.release("1.0.0", package="libq", ecosystem="heron")
    act.advise("A1", package="libz", ecosystem="wren",
               ranges=[{"introduced": None, "fixed": "9.0.0"}])
    act.advise("A2", package="libq", ecosystem="heron",
               ranges=[{"introduced": None, "fixed": "9.0"}])
    act.scan("d1", **{"wren/libz": "1.0.0", "heron/libq": "1.0.0"})
    assert [one["advisory_id"] for one in ops.get("/exposures")[1]["exposures"]] == \
        ["A1", "A2"]
    assert [one["advisory_id"]
            for one in ops.get("/exposures", ecosystem="heron")[1]["exposures"]] == ["A2"]
    assert ops.get("/exposures", ecosystem="crane")[1]["exposures"] == []


def test_the_ecosystem_filter_keeps_pagination_order(service, act, ops):
    act.release("1.0.0", package="libz", ecosystem="wren")
    for number in range(4):
        act.advise(f"A{number}", package="libz", ecosystem="wren",
                   ranges=[{"introduced": None, "fixed": "9.0.0"}])
    act.scan("d1", **{"wren/libz": "1.0.0"})
    got = ops.get("/exposures", ecosystem="wren", limit=2)[1]
    assert [one["advisory_id"] for one in got["exposures"]] == ["A0", "A1"]
    assert got["has_more"] is True


@pytest.mark.parametrize("value", ["pip", "", "PLAIN", "wren "])
def test_a_bad_ecosystem_filter_is_422(service, ops, value):
    assert code(ops.get("/exposures", ecosystem=value)) == (422, "validation_failed")


# ---- yanks -------------------------------------------------------------------------------

def test_a_yank_answers_the_released_spelling(service, act):
    act.release("2.0", package="libz", ecosystem="heron")
    got = act.yank("2.0.0", package="libz", ecosystem="heron")
    assert got[0] == 200
    assert got[1]["yank"]["version"] == "2.0"


def test_a_yank_of_an_unreleased_version_is_409(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    assert code(act.yank("2.0.0", package="libz", ecosystem="wren")) == \
        (409, "unknown_release")


def test_a_second_yank_is_409(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    assert act.yank("1.0.0", package="libz", ecosystem="wren")[0] == 200
    assert code(act.yank("1.0.0", package="libz", ecosystem="wren")) == \
        (409, "already_yanked")


def test_a_yanked_release_is_never_planned(service, act):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        act.release(version, package="libz", ecosystem="wren")
    act.advise(package="libz", ecosystem="wren",
               ranges=[{"introduced": None, "fixed": "1.1.0"}])
    act.scan("d1", **{"wren/libz": "1.0.0"})
    act.yank("1.1.0", package="libz", ecosystem="wren")
    assert upgrades(act.plan(slots=5)) == [("d1", "wren", "libz", "1.2.0")]


def test_a_scan_may_still_report_a_yanked_release(service, act, ops):
    act.release("1.0.0", package="libz", ecosystem="wren")
    act.yank("1.0.0", package="libz", ecosystem="wren")
    assert act.scan("d1", **{"wren/libz": "1.0.0"})[0] == 200
    assert ops.get("/deployments/d1")[1]["deployment"]["packages"][0]["version"] == "1.0.0"


def test_a_yank_needs_a_key(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    status, body = service.call(
        "POST", "/yanks", {}, {"Authorization": "Bearer feed-token"},
        b'{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}')
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_a_yank_replays_with_its_key(service, act):
    act.release("1.0.0", package="libz", ecosystem="wren")
    body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
    first = service.client("feed-token").post("/yanks", body, "y1")
    assert first[0] == 200
    assert service.client("feed-token").post("/yanks", body, "y1") == first


# ---- freezes -----------------------------------------------------------------------------

def test_a_freeze_answers_what_it_freezes(service, team):
    body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
    got = team("t1").post("/freezes", body, "f1")
    assert got[0] == 201
    assert got[1]["freeze"] == body


def test_a_frozen_deployment_is_not_planned(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(day=0, slots=5)) == [("d1", "plain", "libz", "1.1.0")]
    assert ops.post("/freezes", {"deployment_id": "d1", "from": 7, "until": 7, "day": 0},
                    "f1")[0] == 201
    assert upgrades(act.plan(day=7, slots=5)) == []


def test_a_freeze_ends(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert ops.post("/freezes", {"deployment_id": "d1", "from": 7, "until": 7, "day": 0},
                    "f1")[0] == 201
    assert upgrades(act.plan(day=14, slots=5)) == [("d1", "plain", "libz", "1.1.0")]


@pytest.mark.parametrize("body", [
    {"deployment_id": "d1", "from": 0, "until": 3, "day": 1},
    {"deployment_id": "d1", "from": 5, "until": 3, "day": 0},
    {"deployment_id": "d1", "from": -1, "until": 3, "day": 0},
    {"deployment_id": "d1", "from": 1, "until": 3},
    {"deployment_id": "d1", "from": 1, "until": 3, "day": 0, "extra": 1},
])
def test_a_bad_freeze_is_422(service, ops, body):
    assert code(ops.post("/freezes", body, "f")) == (422, "validation_failed")


def test_an_unknown_deployment_freeze_is_404(service, ops):
    assert code(ops.post("/freezes", {"deployment_id": "nope", "from": 1, "until": 2,
                                      "day": 0}, "f")) == (404, "not_found")


def test_another_teams_freeze_is_404(service, team):
    assert code(team("t2").post("/freezes", {"deployment_id": "d1", "from": 1,
                                             "until": 2, "day": 0}, "f")) == \
        (404, "not_found")


def test_a_team_may_freeze_its_own(service, team):
    assert team("t1").post("/freezes", {"deployment_id": "d1", "from": 1, "until": 2,
                                        "day": 0}, "f")[0] == 201


def test_the_scanner_may_not_freeze(service, scanner):
    assert code(scanner.post("/freezes", {"deployment_id": "d1", "from": 1, "until": 2,
                                          "day": 0}, "f")) == (403, "forbidden")


# ---- slot-maximal plans ------------------------------------------------------------------

def test_upgrades_to_one_version_share_a_slot(service, act):
    act.release("1.0-1", package="libq", ecosystem="crane")
    act.release("1.0-2", package="libq", ecosystem="crane")
    act.advise(package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-2"}])
    for deployment_id in ("d1", "d2", "d3"):
        act.scan(deployment_id, **{"crane/libq": "1.0-1"})
    got = upgrades(act.plan(slots=1))
    assert sorted(got) == [(d, "crane", "libq", "1.0-2") for d in ("d1", "d2", "d3")]


def test_a_plain_upgrade_takes_its_own_slot(service, act):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    for deployment_id in ("d1", "d2", "d3"):
        act.scan(deployment_id, libz="1.0.0")
    assert len(upgrades(act.plan(slots=2))) == 2


def test_two_targets_of_one_package_take_two_slots(service, act):
    for version in ("1.0-1", "1.0-2", "1.0-3"):
        act.release(version, package="libq", ecosystem="crane")
    act.advise("A1", package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-2"}])
    act.advise("A2", package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-3"}])
    act.scan("d1", **{"crane/libq": "1.0-1"})
    act.scan("d2", **{"crane/libq": "1.0-2"})
    got = upgrades(act.plan(slots=2))
    assert sorted(got) == [("d1", "crane", "libq", "1.0-2"),
                           ("d2", "crane", "libq", "1.0-3")]


def test_a_full_budget_still_takes_free_joins(service, act):
    """Rule 4: a plan below `slots` only when nothing left would close an exposure.

    `d1` and `d2` run the same crane package; `d3` runs a plain one. With one slot,
    the crane group costs 1 and the plain upgrade costs 1, so only one fits -- but
    once the crane group exists, a second crane deployment joins it for free.
    """
    for version in ("1.0-1", "1.0-2"):
        act.release(version, package="libq", ecosystem="crane")
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise("A1", package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-2"}])
    act.advise("A2", ranges=[{"introduced": None, "fixed": "1.1.0"}])
    act.scan("d1", **{"crane/libq": "1.0-1"})
    act.scan("d2", **{"crane/libq": "1.0-1"})
    act.scan("d3", libz="1.0.0")
    got = upgrades(act.plan(slots=1))
    assert sorted(got) == [("d1", "crane", "libq", "1.0-2"),
                           ("d2", "crane", "libq", "1.0-2")]


def test_a_later_exposure_joins_an_existing_group(service, act):
    """A lower-ranked exposure still joins a group the plan already pays for."""
    for version in ("1.0-1", "1.0-2"):
        act.release(version, package="libq", ecosystem="crane")
    act.advise("A1", package="libq", ecosystem="crane", severity=90,
               ranges=[{"introduced": None, "fixed": "1.0-2"}])
    act.scan("d1", **{"crane/libq": "1.0-1"})
    act.scan("d3", **{"crane/libq": "1.0-1"})
    got = upgrades(act.plan(slots=1))
    assert sorted(got) == [("d1", "crane", "libq", "1.0-2"),
                           ("d3", "crane", "libq", "1.0-2")]


def test_a_plan_never_moves_to_a_yanked_target(service, act):
    for version in ("1.0-1", "1.0-2", "1.0-3"):
        act.release(version, package="libq", ecosystem="crane")
    act.advise(package="libq", ecosystem="crane",
               ranges=[{"introduced": None, "fixed": "1.0-3"}])
    act.scan("d1", **{"crane/libq": "1.0-1"})
    act.yank("1.0-2", package="libq", ecosystem="crane")
    assert upgrades(act.plan(slots=5)) == [("d1", "crane", "libq", "1.0-3")]


def test_a_plan_names_the_released_spelling(service, act):
    act.release("2.0", package="libz", ecosystem="heron")
    act.release("2.1", package="libz", ecosystem="heron")
    act.advise(package="libz", ecosystem="heron",
               ranges=[{"introduced": None, "fixed": "2.1"}])
    act.scan("d1", **{"heron/libz": "2.0.0"})
    assert upgrades(act.plan(slots=5)) == [("d1", "heron", "libz", "2.1")]


def test_a_plan_does_not_mutate_what_runs(service, act, ops):
    act.release("1.0.0")
    act.release("1.1.0")
    act.advise()
    act.scan("d1", libz="1.0.0")
    assert upgrades(act.plan(slots=1)) == [("d1", "plain", "libz", "1.1.0")]
    assert ops.get("/deployments/d1")[1]["deployment"]["packages"] == \
        [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


# ---- the dashboard -----------------------------------------------------------------------

def test_the_dashboard_is_served_without_a_token(service):
    status, body = service.call("GET", "/dashboard", {}, {})
    assert status == 200
    assert type(body).__name__ == "Html"
    assert "dashboard-token" in body.text


def test_the_dashboard_loads_nothing_from_another_host(service):
    _, body = service.call("GET", "/dashboard", {}, {})
    assert "http://" not in body.text and "https://" not in body.text
    assert "@import" not in body.text


def test_the_dashboard_has_every_required_testid(service):
    _, body = service.call("GET", "/dashboard", {}, {})
    for name in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                 "summary-day", "summary-open-exposures", "summary-overdue",
                 "summary-exploited-open", "summary-risk", "exposures-ecosystem",
                 "exposures"):
        assert f'data-testid="{name}"' in body.text or f"data-testid='{name}'" in body.text, name


def test_the_dashboard_offers_five_ecosystems(service):
    _, body = service.call("GET", "/dashboard", {}, {})
    for value in ("plain", "wren", "heron", "crane"):
        assert f'value="{value}"' in body.text, value


def test_the_dashboard_is_not_a_json_route(service):
    assert code(service.call("POST", "/dashboard", {}, {}, b"{}")) == (404, "not_found")
