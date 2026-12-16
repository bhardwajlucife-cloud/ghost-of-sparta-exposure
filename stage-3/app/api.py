"""The HTTP contract: routing, the order of checks, and every response shape.

A request is checked in the order §4 names -- the token, what the caller may do,
the ids in the path, the body, a repeated key, `stale_time`, then the state the
request needs -- and the first failure is the response. Each handler is written in
that order, so the order is visible rather than implied.

Stage 2 adds ecosystems: a package is its ecosystem and its name together, so
every handler that names a package resolves it to a `(ecosystem, package)` key.
"""
from __future__ import annotations

import json
import pathlib
import re
import traceback

from . import validate, versions
from .errors import ApiError, conflict, forbidden, not_found, unauthenticated, validation
from .state import (FEED, OPS, PLAIN, SCANNER, State, canonical, key_text, team_caller)
from .validate import IDENT

DIGITS = re.compile(r"[0-9]+")
BEARER = re.compile(r"Bearer[ ]+(\S+)", re.IGNORECASE)

MAX_LIMIT = 500
DEFAULT_LIMIT = 100

DASHBOARD = "dashboard.html"


class Html:
    """A response body that is not JSON: the dashboard page (stage 2, "Dashboard")."""

    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text


def parse_body(body: bytes) -> dict:
    """A request body as a JSON object (§4)."""
    if not body:
        raise validation("a JSON object body is required")
    try:
        value = json.loads(body)
    except ValueError:
        raise validation("the body is not JSON") from None
    if not isinstance(value, dict):
        raise validation("the body must be a JSON object")
    return value


def bearer(headers) -> str | None:
    """The token of an `Authorization: Bearer <token>` header, or None."""
    found = BEARER.fullmatch((headers.get("Authorization") or "").strip())
    return found.group(1) if found else None


def ecosystem_of(body: dict) -> str:
    """A body's ecosystem, defaulting to `plain` (stage 2, "Ecosystems")."""
    if "ecosystem" not in body:
        return PLAIN
    return validate.ecosystem(body["ecosystem"])


def version_of(ecosystem: str, value, name: str = "version") -> str:
    """A version of `ecosystem`, or 422."""
    if not isinstance(value, str):
        raise validation(f"{name} must be a version of {ecosystem}")
    try:
        versions.order(ecosystem, value)
    except ValueError:
        raise validation(f"{name} must be a version of {ecosystem}") from None
    return value


class Api:
    """The service's endpoints, over a `Store`."""

    def __init__(self, store):
        self.store = store
        self._page: str | None = None

    # ---- entry ---------------------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, headers, body: bytes):
        """Answer one request: (status, JSON payload or None).

        A refusal is an `ApiError` and becomes its envelope. Anything else is a
        defect, and is answered as a `500` envelope rather than dropped: a client
        always gets a response it can read, and the traceback goes to the log.
        """
        try:
            return self._dispatch(method, path, query, headers, body)
        except ApiError as exc:
            return exc.status, exc.envelope()
        except Exception as exc:  # pylint: disable=broad-except
            traceback.print_exc()
            return 500, {"error": {"code": "internal_error",
                                   "message": f"{type(exc).__name__}: {exc}"}}

    def _dispatch(self, method, path, query, headers, body):
        parts = [one for one in path.split("/") if one]
        if not parts:
            raise not_found("no such route")
        if parts[0] == "health":
            if len(parts) != 1 or method != "GET":
                raise not_found("no such route")
            return 200, {"status": "ok"}
        if parts[0] == "_test":
            return self._test(method, parts, body)
        if parts[0] == "dashboard":
            if len(parts) != 1 or method != "GET":
                raise not_found("no such route")
            return 200, Html(self._dashboard())
        if method == "GET":
            with self.store.lock.read():
                return self._authed(method, parts, query, headers, body)
        with self.store.lock.write():
            return self._authed(method, parts, query, headers, body)

    def _authed(self, method, parts, query, headers, body):
        token = bearer(headers)
        caller = self.store.state.caller_of(token) if token else None
        if caller is None:
            raise unauthenticated()
        route = (method, len(parts), parts[0])
        if route == ("POST", 1, "tokens"):
            return self._tokens(caller, "/tokens", headers, body)
        if route == ("POST", 1, "releases"):
            return self._releases(caller, "/releases", headers, body)
        if route == ("POST", 1, "advisories"):
            return self._advisories(caller, "/advisories", headers, body)
        if route == ("POST", 3, "advisories") and parts[2] == "exploited":
            return self._exploited(caller, parts[1], headers, body)
        if route == ("GET", 2, "advisories"):
            return self._advisory(caller, parts[1])
        if route == ("POST", 1, "yanks"):
            return self._yanks(caller, "/yanks", headers, body)
        if route == ("POST", 1, "freezes"):
            return self._freezes(caller, "/freezes", headers, body)
        if route == ("POST", 3, "deployments") and parts[2] == "scans":
            return self._scans(caller, parts[1], headers, body)
        if route == ("POST", 3, "deployments") and parts[2] == "changes":
            return self._changes(caller, parts[1], headers, body)
        if route == ("GET", 2, "deployments"):
            return self._deployment(caller, parts[1], query)
        if route == ("GET", 1, "exposures"):
            return self._exposures(caller, query)
        if route == ("POST", 1, "plans"):
            return self._plans(caller, "/plans", headers, body)
        if route == ("GET", 1, "summary"):
            return self._summary(caller, query)
        raise not_found("no such route")

    def _dashboard(self) -> str:
        """The dashboard page, served from beside this module (stage 2, "Dashboard")."""
        if self._page is None:
            path = pathlib.Path(__file__).resolve().parent / DASHBOARD
            self._page = path.read_text(encoding="utf-8")
        return self._page

    # ---- the test surface ----------------------------------------------------------------

    def _test(self, method, parts, body):
        if len(parts) != 2:
            raise not_found("no such route")
        what = parts[1]
        if what == "reset":
            if method != "POST":
                raise not_found("no such route")
            document = parse_body(body)
            with self.store.lock.write():
                fresh = State()
                fresh.reset(document)
                self.store.replace(fresh)
            return 204, None
        if what == "export":
            if method != "GET":
                raise not_found("no such route")
            with self.store.lock.read():
                return 200, self.store.state.to_document()
        if what == "import":
            if method != "POST":
                raise not_found("no such route")
            document = parse_body(body)
            with self.store.lock.write():
                fresh = State()
                fresh.from_document(document)
                self.store.replace(fresh)
            return 204, None
        raise not_found("no such route")

    # ---- shared checks -------------------------------------------------------------------

    @staticmethod
    def _require(caller: str, allowed) -> None:
        if caller not in allowed:
            raise forbidden()

    @staticmethod
    def _require_team_or_ops(caller: str) -> None:
        if caller != OPS and not caller.startswith("team:"):
            raise forbidden()

    def _as_of(self, query) -> int | None:
        """The `as_of` query parameter (stage 3, "Reading the past"), or None."""
        if "as_of" not in query:
            return None
        values = query["as_of"]
        if len(values) != 1 or DIGITS.fullmatch(values[0]) is None:
            raise validation("as_of must be a day")
        day = int(values[0])
        state = self.store.state
        if day < state.as_of_floor or day > state.highest_day:
            raise validation("as_of must be a day from 0 to the highest accepted day")
        return day

    def _stale(self, day: int) -> None:
        if day < self.store.state.highest_day:
            raise conflict("stale_time", "day is lower than the highest accepted day")

    def _idempotent(self, caller, path, headers, body, run):
        """Recognise a repeat (§12), then run the request and cache its answer."""
        key = headers.get("Idempotency-Key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            raise validation("Idempotency-Key must be 1 to 200 characters")
        state = self.store.state
        text = canonical(body)
        entry = state.idem.get((caller, key))
        if entry is not None:
            if entry.get("path") != path or entry.get("body") != text:
                raise conflict("idempotency_key_reuse",
                               "this key was used for a different request")
            return entry["status"], entry.get("response")
        try:
            status, response, records = run()
        except ApiError as exc:
            self._cache(caller, key, path, text, exc.status, exc.envelope(), ())
            raise
        self._cache(caller, key, path, text, status, response, records)
        return status, response

    def _cache(self, caller, key, path, text, status, response, records) -> None:
        """Cache one completed response and make it durable with its mutation."""
        entry = {"path": path, "body": text, "status": status, "response": response}
        self.store.state.apply_idem(caller, key, entry)
        self.store.commit([*records,
                           {"op": "idem", "caller": caller, "key": key, "entry": entry}])

    # ---- §5 tokens -----------------------------------------------------------------------

    def _tokens(self, caller, path, headers, body):
        self._require(caller, {OPS})
        body = parse_body(body)
        validate.mapping(body, "the body", ("token", "day", "role", "team_id"))
        token = validate.text(validate.field(body, "token"), "token")
        day = validate.integer(validate.field(body, "day"), "day", 0)
        has_role, has_team = "role" in body, "team_id" in body
        if has_role == has_team:
            raise validation("the body names exactly one of role and team_id")
        role = team_id = None
        if has_role:
            role = body["role"]
            if role not in (FEED, SCANNER):
                raise validation("role must be feed or scanner")
        else:
            team_id = validate.identifier(body["team_id"], "team_id")

        def run():
            state = self.store.state
            self._stale(day)
            if team_id is not None:
                if team_id not in state.teams:
                    raise not_found(f"no team {team_id}")
                target = team_caller(team_id)
            else:
                target = role
            if token in state.taken:
                raise conflict("token_taken", "that token is or was held by a caller")
            state.apply_token(target, token, day)
            answer = {"team_id": team_id} if team_id is not None else {"role": role}
            answer["day"] = day
            return 200, {"token": answer}, [
                {"op": "token", "caller": target, "token": token, "day": day}]

        return self._idempotent(caller, path, headers, body, run)

    # ---- §6 releases ---------------------------------------------------------------------

    def _releases(self, caller, path, headers, body):
        self._require(caller, {FEED})
        body = parse_body(body)
        validate.mapping(body, "the body",
                         ("ecosystem", "package", "version", "day", "requires"))
        ecosystem = ecosystem_of(body)
        package = validate.package_name(validate.field(body, "package"))
        version = version_of(ecosystem, validate.field(body, "version"))
        day = validate.integer(validate.field(body, "day"), "day", 0)
        requires = self._requires(body.get("requires", []), ecosystem, package)
        key = (ecosystem, package)

        def run():
            state = self.store.state
            self._stale(day)
            if state.released(key, version):
                raise conflict("already_released", f"{package} {version} is already released")
            state.apply_release(key, version, day, requires)
            return 201, {"release": {"ecosystem": ecosystem, "package": package,
                                     "version": version, "day": day,
                                     "requires": requires}}, [
                {"op": "release", "package": key_text(key), "version": version, "day": day,
                 "requires": requires}]

        return self._idempotent(caller, path, headers, body, run)

    # ---- §7 advisories -------------------------------------------------------------------

    @staticmethod
    def _requires(value, ecosystem: str, package: str) -> list[dict]:
        """A release's requirements (stage 3, "Requirements")."""
        if not isinstance(value, list) or len(value) > 10:
            raise validation("requires must be a list of at most 10 requirements")
        out, seen = [], set()
        for one in value:
            validate.mapping(one, "a requirement", ("package", "range"))
            name = validate.package_name(validate.field(one, "package"),
                                         "required package")
            if name == package:
                raise validation("a release cannot require itself")
            if name in seen:
                raise validation("a release names a requirement twice")
            seen.add(name)
            span = validate.mapping(validate.field(one, "range"),
                                    "a requirement's range", ("introduced", "fixed"))
            low = validate.field(span, "introduced")
            high = validate.field(span, "fixed")
            low_at = None if low is None else versions.order(
                ecosystem, version_of(ecosystem, low, "introduced"))
            high_at = None if high is None else versions.order(
                ecosystem, version_of(ecosystem, high, "fixed"))
            if low_at is not None and high_at is not None and low_at >= high_at:
                raise validation("introduced must be older than fixed")
            out.append({"package": name,
                        "range": {"introduced": low, "fixed": high}})
        return out

    @staticmethod
    def _ranges(value, ecosystem: str) -> list[dict]:
        if not isinstance(value, list) or not 1 <= len(value) <= 10:
            raise validation("ranges must hold 1 to 10 ranges")
        out = []
        for one in value:
            validate.mapping(one, "a range", ("introduced", "fixed"))
            introduced, fixed = one["introduced"], one["fixed"]
            low = None if introduced is None else versions.order(
                ecosystem, version_of(ecosystem, introduced, "introduced"))
            high = None if fixed is None else versions.order(
                ecosystem, version_of(ecosystem, fixed, "fixed"))
            if low is not None and high is not None and low >= high:
                raise validation("introduced must be older than fixed")
            out.append({"introduced": introduced, "fixed": fixed})
        return out

    def _advisories(self, caller, path, headers, body):
        self._require(caller, {FEED})
        body = parse_body(body)
        validate.mapping(body, "the body",
                         ("advisory_id", "ecosystem", "package", "ranges", "severity",
                          "likelihood", "day"))
        advisory_id = validate.identifier(validate.field(body, "advisory_id"), "advisory_id")
        ecosystem = ecosystem_of(body)
        package = validate.package_name(validate.field(body, "package"))
        ranges = self._ranges(validate.field(body, "ranges"), ecosystem)
        severity = validate.integer(validate.field(body, "severity"), "severity", 0, 100)
        likelihood = validate.integer(validate.field(body, "likelihood"), "likelihood", 0, 1000)
        day = validate.integer(validate.field(body, "day"), "day", 0)

        def run():
            state = self.store.state
            self._stale(day)
            if advisory_id in state.advisories:
                raise conflict("already_exists", f"advisory {advisory_id} is already published")
            state.apply_advisory({"advisory_id": advisory_id, "ecosystem": ecosystem,
                                  "package": package, "ranges": ranges,
                                  "severity": severity, "likelihood": likelihood,
                                  "published_day": day, "exploited_day": None}, day)
            return 201, {"advisory": state.advisory_record(advisory_id)}, [
                {"op": "advisory", "day": day,
                 "advisory": {"advisory_id": advisory_id, "ecosystem": ecosystem,
                              "package": package, "ranges": ranges, "severity": severity,
                              "likelihood": likelihood, "published_day": day,
                              "exploited_day": None}}]

        return self._idempotent(caller, path, headers, body, run)

    def _exploited(self, caller, advisory_id, headers, body):
        self._require(caller, {FEED})
        state = self.store.state
        if advisory_id not in state.advisories:
            raise not_found(f"no advisory {advisory_id}")
        body = parse_body(body)
        validate.mapping(body, "the body", ("day",))
        day = validate.integer(validate.field(body, "day"), "day", 0)

        def run():
            self._stale(day)
            if state.advisories[advisory_id]["exploited_day"] is not None:
                raise conflict("already_exploited", "that advisory is already flagged")
            state.apply_exploited(advisory_id, day)
            return 200, {"advisory": state.advisory_record(advisory_id)}, [
                {"op": "exploited", "advisory_id": advisory_id, "day": day}]

        return self._idempotent(caller, f"/advisories/{advisory_id}/exploited", headers, body,
                                run)

    def _advisory(self, caller, advisory_id):
        self._require(caller, {OPS})
        state = self.store.state
        if advisory_id not in state.advisories:
            raise not_found(f"no advisory {advisory_id}")
        return 200, {"advisory": state.advisory_record(advisory_id)}

    # ---- stage 2: yanks ------------------------------------------------------------------

    def _yanks(self, caller, path, headers, body):
        self._require(caller, {FEED})
        body = parse_body(body)
        validate.mapping(body, "the body", ("ecosystem", "package", "version", "day"))
        ecosystem = ecosystem_of(body)
        package = validate.package_name(validate.field(body, "package"))
        version = version_of(ecosystem, validate.field(body, "version"))
        day = validate.integer(validate.field(body, "day"), "day", 0)
        key = (ecosystem, package)

        def run():
            state = self.store.state
            self._stale(day)
            if not state.released(key, version):
                raise conflict("unknown_release", f"{package} {version} is not released")
            if state.yanked(key, version):
                raise conflict("already_yanked", f"{package} {version} is already yanked")
            spelling = state.released_spelling(key, version) or version
            state.apply_yank(key, spelling, day)
            return 200, {"yank": {"ecosystem": ecosystem, "package": package,
                                  "version": spelling, "day": day}}, [
                {"op": "yank", "package": key_text(key), "version": spelling, "day": day}]

        return self._idempotent(caller, path, headers, body, run)

    # ---- stage 2: freezes ----------------------------------------------------------------

    def _freezes(self, caller, path, headers, body):
        self._require_team_or_ops(caller)
        body = parse_body(body)
        validate.mapping(body, "the body", ("deployment_id", "from", "until", "day"))
        deployment_id = validate.identifier(validate.field(body, "deployment_id"),
                                            "deployment_id")
        day = validate.integer(validate.field(body, "day"), "day", 0)
        start = validate.integer(validate.field(body, "from"), "from", 0)
        until = validate.integer(validate.field(body, "until"), "until", 0)
        if start < day:
            raise validation("from must be at least day")
        if until < start:
            raise validation("until must be at least from")

        def run():
            state = self.store.state
            self._stale(day)
            if deployment_id not in state.deployments:
                raise not_found(f"no deployment {deployment_id}")
            if caller != OPS and \
                    state.deployments[deployment_id]["team_id"] != caller[len("team:"):]:
                raise not_found(f"no deployment {deployment_id}")
            state.apply_freeze(deployment_id, start, until, day)
            return 201, {"freeze": {"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day}}, [
                {"op": "freeze", "deployment_id": deployment_id, "start": start,
                 "until": until, "day": day}]

        return self._idempotent(caller, path, headers, body, run)

    # ---- §8 deployments ------------------------------------------------------------------

    @staticmethod
    def _packages(value) -> dict:
        if not isinstance(value, list):
            raise validation("packages must be a list")
        out: dict[tuple, str] = {}
        for one in value:
            validate.mapping(one, "a package", ("ecosystem", "package", "version"))
            ecosystem = ecosystem_of(one)
            package = validate.package_name(validate.field(one, "package"))
            version = version_of(ecosystem, validate.field(one, "version"))
            key = (ecosystem, package)
            if key in out:
                raise validation(f"{package} is listed twice in {ecosystem}")
            out[key] = version
        return out

    def _scans(self, caller, deployment_id, headers, body):
        self._require(caller, {SCANNER})
        state = self.store.state
        if deployment_id not in state.deployments:
            raise not_found(f"no deployment {deployment_id}")
        body = parse_body(body)
        validate.mapping(body, "the body", ("day", "packages"))
        day = validate.integer(validate.field(body, "day"), "day", 0)
        packages = self._packages(validate.field(body, "packages"))

        def run():
            self._stale(day)
            for key, version in packages.items():
                if not state.released(key, version):
                    raise conflict("unknown_release",
                                   f"{key[1]} {version} is not released in {key[0]}")
            state.apply_scan(deployment_id, day, packages)
            return 200, {"deployment": state.deployment_record(deployment_id)}, [
                {"op": "scan", "deployment_id": deployment_id, "day": day,
                 "packages": {key_text(key): version for key, version in packages.items()}}]

        return self._idempotent(caller, f"/deployments/{deployment_id}/scans", headers, body,
                                run)

    def _changes(self, caller, deployment_id, headers, body):
        self._require(caller, {OPS})
        state = self.store.state
        if deployment_id not in state.deployments:
            raise not_found(f"no deployment {deployment_id}")
        body = parse_body(body)
        validate.mapping(body, "the body", ("day", "criticality", "windows"))
        day = validate.integer(validate.field(body, "day"), "day", 0)
        criticality = windows = None
        if "criticality" in body:
            criticality = validate.integer(body["criticality"], "criticality", 1, 5)
        if "windows" in body:
            windows = validate.windows(body["windows"])
        if criticality is None and windows is None:
            raise validation("a change carries criticality or windows")

        def run():
            self._stale(day)
            state.apply_change(deployment_id, day, criticality, windows)
            return 200, {"deployment": state.deployment_record(deployment_id)}, [
                {"op": "change", "deployment_id": deployment_id, "day": day,
                 "criticality": criticality, "windows": windows}]

        return self._idempotent(caller, f"/deployments/{deployment_id}/changes", headers, body,
                                run)

    def _deployment(self, caller, deployment_id, query):
        self._require_team_or_ops(caller)
        state = self.store.state
        if deployment_id not in state.deployments:
            raise not_found(f"no deployment {deployment_id}")
        if caller != OPS and state.deployments[deployment_id]["team_id"] != \
                caller[len("team:"):]:
            raise not_found(f"no deployment {deployment_id}")
        unknown = sorted(set(query) - {"as_of"})
        if unknown:
            raise validation(f"unknown query parameter(s): {', '.join(unknown)}")
        as_of = self._as_of(query)
        record = (state.deployment_record(deployment_id) if as_of is None
                  else state.deployment_at(deployment_id, as_of))
        return 200, {"deployment": record}

    # ---- §9 exposures --------------------------------------------------------------------

    def _exposures(self, caller, query):
        self._require_team_or_ops(caller)
        state = self.store.state
        limit = DEFAULT_LIMIT
        if "limit" in query:
            raw = query["limit"][-1]
            if DIGITS.fullmatch(raw) is None:
                raise validation("limit must be an integer from 1 to 500")
            limit = int(raw)
            if not 1 <= limit <= MAX_LIMIT:
                raise validation("limit must be an integer from 1 to 500")
        after = None
        if "after" in query:
            raw = query["after"][-1]
            halves = raw.split("/")
            if len(halves) != 2 or not all(IDENT.fullmatch(one) for one in halves):
                raise validation("after must be two ids joined by /")
            after = (halves[0], halves[1])
        ecosystem = None
        if "ecosystem" in query:
            ecosystem = validate.ecosystem(query["ecosystem"][-1])
        deployment_id = None
        if "deployment_id" in query:
            deployment_id = query["deployment_id"][-1]
            if deployment_id not in state.deployments:
                raise not_found(f"no deployment {deployment_id}")
            if caller != OPS and state.deployments[deployment_id]["team_id"] != \
                    caller[len("team:"):]:
                raise not_found(f"no deployment {deployment_id}")
        as_of = self._as_of(query)
        team = None if caller == OPS else caller[len("team:"):]
        if as_of is None:
            rows, has_more = state.exposure_rows(deployment_id, team, ecosystem, after, limit)
        else:
            rows, has_more = state.exposure_rows_at(as_of, deployment_id, team, ecosystem,
                                                    after, limit)
        return 200, {"exposures": rows, "has_more": has_more}

    # ---- §10 plans -----------------------------------------------------------------------

    def _plans(self, caller, path, headers, body):
        self._require(caller, {OPS})
        body = parse_body(body)
        validate.mapping(body, "the body", ("day", "slots"))
        day = validate.integer(validate.field(body, "day"), "day", 0)
        slots = validate.integer(validate.field(body, "slots"), "slots", 0, 1000)

        def run():
            state = self.store.state
            self._stale(day)
            if day in state.plans:
                raise conflict("already_planned", f"day {day} already has a plan")
            upgrades = state.make_plan(day, slots)
            state.apply_plan(day, slots, upgrades)
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}, [
                {"op": "plan", "day": day, "slots": slots, "upgrades": upgrades}]

        return self._idempotent(caller, path, headers, body, run)

    # ---- §11 summary ---------------------------------------------------------------------

    def _summary(self, caller, query):
        self._require(caller, {OPS})
        as_of = self._as_of(query)
        state = self.store.state
        return 200, state.summary() if as_of is None else state.summary_at(as_of)
