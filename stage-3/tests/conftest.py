"""Shared fixtures: the service in-process, driven through its HTTP handler.

The tests call `Api.handle` directly, so they need no socket, no Docker and no
network, and they still exercise the same routing, validation and durability code
the server does.
"""
from __future__ import annotations

import json
import pathlib
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.api import Api  # noqa: E402
from app.store import Store  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def fleet(deployments=3, teams=2) -> dict:
    """A reset body: `d1` patches on day 0, `d2` on days 0 and 3, `d3` every day."""
    windows = ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
    criticality = (3, 5, 1)
    team_ids = [f"t{i + 1}" for i in range(teams)]
    return {
        "teams": [{"team_id": t, "token": f"team-token-{t}"} for t in team_ids],
        "deployments": [{"deployment_id": f"d{i + 1}", "team_id": team_ids[i % teams],
                         "criticality": criticality[i % 3], "windows": list(windows[i % 3])}
                        for i in range(deployments)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


class Client:
    """One caller: a token, and the calls it makes."""

    def __init__(self, service, token=None):
        self.service, self.token = service, token

    def _headers(self, key):
        headers = {}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        return headers

    def get(self, path, **query):
        return self.service.call("GET", path, {k: [str(v)] for k, v in query.items()},
                                 self._headers(None))

    def post(self, path, body, key="k"):
        return self.service.call("POST", path, {}, self._headers(key),
                                 json.dumps(body).encode())


class Service:
    """The service over a store in a temporary folder."""

    def __init__(self, folder):
        self.store = Store(folder)
        self.api = Api(self.store)
        self.keys = 0

    def call(self, method, path, query, headers, body=b""):
        return self.api.handle(method, path, query, headers, body)

    def client(self, token=None):
        return Client(self, token)

    def key(self):
        self.keys += 1
        return f"key-{self.keys}"

    def reset(self, body=None):
        status, _ = self.call("POST", "/_test/reset", {}, {},
                              json.dumps(body or fleet()).encode())
        assert status == 204
        return body or fleet()


@pytest.fixture
def service(tmp_path):
    """A fresh service with the small fleet reset."""
    made = Service(tmp_path / "data")
    made.reset()
    return made


@pytest.fixture
def feed(service):
    """The feed's client."""
    return service.client(FEED)


@pytest.fixture
def scanner(service):
    """The scanner's client."""
    return service.client(SCANNER)


@pytest.fixture
def ops(service):
    """Operations' client."""
    return service.client(OPS)


@pytest.fixture
def team(service):
    """A team's client by team id."""
    return lambda team_id: service.client(f"team-token-{team_id}")


@pytest.fixture
def act(service, feed, scanner, ops):
    """One call per kind of request, each with a fresh idempotency key."""
    def release(version, day=0, package="libz", ecosystem=None, requires=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return feed.post("/releases", body, service.key())

    def advise(advisory_id="A1", day=0, **changes):
        body = {"advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": day}
        return feed.post("/advisories", {**body, **changes}, service.key())

    def scan(deployment_id, day=0, **running):
        """Scan with `package=version` pairs, or `ecosystem/package=version`."""
        packages = []
        for name, version in sorted(running.items()):
            if "/" in name:
                ecosystem, _, package = name.partition("/")
                entry = {"ecosystem": ecosystem, "package": package, "version": version}
            else:
                entry = {"package": name, "version": version}
            packages.append(entry)
        return scanner.post(f"/deployments/{deployment_id}/scans",
                            {"day": day, "packages": packages}, service.key())

    def plan(day=0, slots=1):
        return ops.post("/plans", {"day": day, "slots": slots}, service.key())

    def flag(advisory_id="A1", day=0):
        return feed.post(f"/advisories/{advisory_id}/exploited", {"day": day}, service.key())

    def yank(version, day=0, package="libz", ecosystem=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return feed.post("/yanks", body, service.key())

    return SimpleNamespace(release=release, advise=advise, scan=scan, plan=plan, flag=flag,
                           yank=yank)
