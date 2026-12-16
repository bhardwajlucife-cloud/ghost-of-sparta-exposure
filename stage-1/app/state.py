"""The service's state and the rules that change it.

Every mutation is a method here, so the same code runs when a request arrives and
when the durable log is replayed after a restart. Nothing in this module knows
about HTTP.
"""
from __future__ import annotations

import bisect
import hashlib
import json

from . import domain, validate
from .errors import validation
from .validate import is_int, parse_version

FORMAT = "exposure/stage-1"
DOCUMENT_VERSION = 1

FEED, SCANNER, OPS = "feed", "scanner", "ops"


def team_caller(team_id: str) -> str:
    """The caller key of a team."""
    return f"team:{team_id}"


def canonical(value) -> str:
    """A canonical JSON text, so two equal bodies hash the same."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(payload) -> str:
    """The SHA-256 of a payload's canonical text."""
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


class State:
    """Everything the service knows, and the operations that change it."""

    def __init__(self):
        self.teams: dict[str, str] = {}            # team_id -> the token it holds now
        self.tokens: dict[str, str] = {}           # token -> caller key
        self.taken: set[str] = set()               # every token any caller has held
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[str]] = {}   # package -> versions, in release order
        self.release_set: dict[str, set[str]] = {}
        self.advisories: dict[str, dict] = {}
        self.exposures: dict[str, dict] = {}       # deployment -> {advisory: episode}
        self.plans: dict[int, dict] = {}
        self.changes: list[dict] = []
        self.highest_day = 0
        self.idem: dict[tuple[str, str], dict] = {}
        self.seq = 0
        # derived indexes, rebuilt from the above
        self.by_package: dict[str, list[str]] = {}
        self.deployments_by_package: dict[str, set[str]] = {}
        self.release_gen: dict[str, int] = {}
        self._ranges: dict[str, list] = {}
        self._closers: dict[str, tuple] = {}
        self._sorted: list[tuple[str, str]] | None = None
        self._versions: dict[str, tuple] = {}
        self._inside: dict[tuple[str, str], bool] = {}

    # ---- reset ---------------------------------------------------------------------------

    def reset(self, body) -> None:
        """Replace all state with a reset body (§4). Raises before changing anything."""
        validate.mapping(body, "the reset body",
                         ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        teams = validate.field(body, "teams")
        deployments = validate.field(body, "deployments")
        if not isinstance(teams, list):
            raise validation("teams must be a list")
        if not isinstance(deployments, list):
            raise validation("deployments must be a list")

        fresh = State()
        seen_tokens: set[str] = set()
        for one in teams:
            validate.mapping(one, "a team", ("team_id", "token"))
            team_id = validate.identifier(validate.field(one, "team_id"), "team_id")
            token = validate.text(validate.field(one, "token"), "token")
            if team_id in fresh.teams:
                raise validation(f"team_id {team_id} is repeated")
            if token in seen_tokens:
                raise validation("tokens must be unique")
            seen_tokens.add(token)
            fresh.teams[team_id] = token
            fresh.tokens[token] = team_caller(team_id)
        for role in (FEED, SCANNER, OPS):
            token = validate.text(validate.field(body, f"{role}_token"), f"{role}_token")
            if token in seen_tokens:
                raise validation("tokens must be unique")
            seen_tokens.add(token)
            fresh.tokens[token] = role
        for one in deployments:
            validate.mapping(one, "a deployment",
                             ("deployment_id", "team_id", "criticality", "windows"))
            deployment_id = validate.identifier(validate.field(one, "deployment_id"),
                                                "deployment_id")
            team_id = validate.identifier(validate.field(one, "team_id"), "team_id")
            criticality = validate.integer(validate.field(one, "criticality"), "criticality", 1, 5)
            windows = validate.windows(validate.field(one, "windows"))
            if deployment_id in fresh.deployments:
                raise validation(f"deployment_id {deployment_id} is repeated")
            if team_id not in fresh.teams:
                raise validation(f"team_id {team_id} is not a listed team")
            fresh.deployments[deployment_id] = {
                "team_id": team_id, "criticality": criticality, "windows": windows,
                "packages": {}, "last_scan_day": None}
        fresh.taken = set(seen_tokens)
        self.__dict__.update(fresh.__dict__)

    # ---- callers -------------------------------------------------------------------------

    def caller_of(self, token: str) -> str | None:
        """The caller key holding `token`, or None."""
        return self.tokens.get(token)

    def apply_token(self, caller: str, token: str, day: int) -> None:
        """Give `caller` a new token; its old one stops being known (§5)."""
        for held, owner in list(self.tokens.items()):
            if owner == caller:
                del self.tokens[held]
        self.tokens[token] = caller
        self.taken.add(token)
        if caller.startswith("team:"):
            self.teams[caller[len("team:"):]] = token
        self._bump(day)

    # ---- releases and advisories ---------------------------------------------------------

    def apply_release(self, package: str, version: str, day: int) -> None:
        """Publish a release (§6)."""
        self.releases.setdefault(package, []).append(version)
        self.release_set.setdefault(package, set()).add(version)
        self.release_gen[package] = self.release_gen.get(package, 0) + 1
        self._bump(day)

    def apply_advisory(self, advisory: dict, day: int) -> None:
        """Publish an advisory and open the exposures it creates (§7, §9)."""
        self.advisories[advisory["advisory_id"]] = dict(advisory)
        self.by_package.setdefault(advisory["package"], []).append(advisory["advisory_id"])
        self._ranges.pop(advisory["advisory_id"], None)
        self._bump(day)
        for deployment_id in sorted(self.deployments_by_package.get(advisory["package"], ())):
            self._recompute(deployment_id, day)

    def apply_exploited(self, advisory_id: str, day: int) -> None:
        """Flag an advisory exploited (§7)."""
        self.advisories[advisory_id]["exploited_day"] = day
        self._bump(day)

    # ---- deployments ---------------------------------------------------------------------

    def apply_scan(self, deployment_id: str, day: int, packages: dict) -> None:
        """Replace what a deployment runs and recompute its exposures (§8, §9)."""
        deployment = self.deployments[deployment_id]
        for package in deployment["packages"]:
            holders = self.deployments_by_package.get(package)
            if holders is not None:
                holders.discard(deployment_id)
        deployment["packages"] = dict(packages)
        for package in packages:
            self.deployments_by_package.setdefault(package, set()).add(deployment_id)
        deployment["last_scan_day"] = day
        self._bump(day)
        self._recompute(deployment_id, day)

    def apply_change(self, deployment_id: str, day: int, criticality: int | None,
                     windows: list[int] | None) -> None:
        """Change a deployment's criticality or windows (§8)."""
        deployment = self.deployments[deployment_id]
        if criticality is not None:
            deployment["criticality"] = criticality
        if windows is not None:
            deployment["windows"] = list(windows)
        self.changes.append({"deployment_id": deployment_id, "day": day,
                             "criticality": deployment["criticality"],
                             "windows": list(deployment["windows"])})
        self._bump(day)

    def apply_plan(self, day: int, slots: int, upgrades: list[dict]) -> None:
        """Record a day's plan (§10). A plan changes nothing a deployment runs."""
        self.plans[day] = {"day": day, "slots": slots,
                           "upgrades": [dict(one) for one in upgrades]}
        self._bump(day)

    def apply_idem(self, caller: str, key: str, entry: dict) -> None:
        """Cache one completed response (§12)."""
        self.idem[(caller, key)] = entry

    def _bump(self, day: int) -> None:
        if day > self.highest_day:
            self.highest_day = day

    # ---- exposures -----------------------------------------------------------------------

    def _range_tuples(self, advisory_id: str) -> list:
        cached = self._ranges.get(advisory_id)
        if cached is None:
            cached = [(None if one["introduced"] is None else parse_version(one["introduced"]),
                       None if one["fixed"] is None else parse_version(one["fixed"]))
                      for one in self.advisories[advisory_id]["ranges"]]
            self._ranges[advisory_id] = cached
        return cached

    def at(self, version: str) -> tuple:
        """A version as comparable numbers, cached: the same text is parsed once."""
        found = self._versions.get(version)
        if found is None:
            found = self._versions[version] = parse_version(version)
        return found

    def inside(self, advisory_id: str, at: tuple) -> bool:
        """Whether a version lies inside any of an advisory's ranges (§3)."""
        for introduced, fixed in self._range_tuples(advisory_id):
            if (introduced is None or at >= introduced) and (fixed is None or at < fixed):
                return True
        return False

    def covers(self, advisory_id: str, version: str) -> bool:
        """`inside` for a version's text, cached: an advisory's ranges never change."""
        key = (advisory_id, version)
        found = self._inside.get(key)
        if found is None:
            found = self._inside[key] = self.inside(advisory_id, self.at(version))
        return found

    def _recompute(self, deployment_id: str, day: int) -> None:
        """Open, update and close a deployment's exposures (§1 rule 2, §9)."""
        deployment = self.deployments[deployment_id]
        held = self.exposures.setdefault(deployment_id, {})
        holding: dict[str, tuple[str, str]] = {}
        for package, version in deployment["packages"].items():
            for advisory_id in self.by_package.get(package, ()):
                if self.covers(advisory_id, version):
                    holding[advisory_id] = (package, version)
        changed = False
        for advisory_id in [one for one in held if one not in holding]:
            del held[advisory_id]
            changed = True
        for advisory_id, (package, version) in holding.items():
            episode = held.get(advisory_id)
            if episode is None:
                held[advisory_id] = {
                    "package": package, "version": version, "opened_day": day,
                    "fix_by": domain.fix_by(day, self.advisories[advisory_id]["severity"])}
                changed = True
            elif episode["version"] != version or episode["package"] != package:
                episode["version"] = version
                episode["package"] = package
                changed = True
        if changed:
            self._sorted = None

    def sorted_pairs(self) -> list[tuple[str, str]]:
        """Every open exposure's (deployment_id, advisory_id), in §9's order."""
        if self._sorted is None:
            self._sorted = sorted((deployment_id, advisory_id)
                                  for deployment_id, held in self.exposures.items()
                                  for advisory_id in held)
        return self._sorted

    def exposure_row(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as §9 shows it."""
        episode = self.exposures[deployment_id][advisory_id]
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": episode["package"], "version": episode["version"],
                "opened_day": episode["opened_day"], "fix_by": episode["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": self.highest_day > episode["fix_by"]}

    def exposure_rows(self, deployment_id: str | None = None, team_id: str | None = None,
                      after: tuple[str, str] | None = None,
                      limit: int = 100) -> tuple[list, bool]:
        """A page of open exposures (§9): `deployment_id` order, then `advisory_id`."""
        pairs = self.sorted_pairs()
        if deployment_id is not None:
            pairs = [one for one in pairs if one[0] == deployment_id]
        elif team_id is not None:
            pairs = [one for one in pairs
                     if self.deployments[one[0]]["team_id"] == team_id]
        start = 0 if after is None else bisect.bisect_right(pairs, after)
        stop = start + limit
        return ([self.exposure_row(d, a) for d, a in pairs[start:stop]],
                len(pairs) > stop)

    # ---- views ---------------------------------------------------------------------------

    def deployment_record(self, deployment_id: str) -> dict:
        """A deployment as §8 shows it."""
        deployment = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": list(deployment["windows"]),
                "packages": [{"package": package, "version": version}
                             for package, version in sorted(deployment["packages"].items())],
                "last_scan_day": deployment["last_scan_day"]}

    def advisory_record(self, advisory_id: str) -> dict:
        """An advisory as §7 shows it."""
        advisory = self.advisories[advisory_id]
        return {"advisory_id": advisory_id, "package": advisory["package"],
                "ranges": [dict(one) for one in advisory["ranges"]],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"]}

    def summary(self) -> dict:
        """The fleet as of the highest accepted day (§11)."""
        day = self.highest_day
        open_count = overdue = exploited = risk = 0
        for deployment_id, advisory_id in self.sorted_pairs():
            episode = self.exposures[deployment_id][advisory_id]
            advisory = self.advisories[advisory_id]
            open_count += 1
            if day > episode["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited += 1
            risk += domain.weight(self.deployments[deployment_id]["criticality"],
                                  advisory["severity"], advisory["exploited_day"], day,
                                  episode["fix_by"])
        return {"day": day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- planning ------------------------------------------------------------------------

    def _closing_versions(self, advisory_id: str, package: str) -> tuple[list, list]:
        """Released versions of `package` outside every range of the advisory, oldest first."""
        generation = self.release_gen.get(package, 0)
        cached = self._closers.get(advisory_id)
        if cached is not None and cached[0] == generation:
            return cached[1], cached[2]
        keys, values = [], []
        for version in self.releases.get(package, ()):
            if not self.covers(advisory_id, version):
                keys.append(self.at(version))
                values.append(version)
        order = sorted(range(len(keys)), key=keys.__getitem__)
        keys = [keys[index] for index in order]
        values = [values[index] for index in order]
        self._closers[advisory_id] = (generation, keys, values)
        return keys, values

    def closing_target(self, advisory_id: str, package: str, version: str) -> str | None:
        """The oldest released version newer than `version` that closes the exposure (§14)."""
        keys, values = self._closing_versions(advisory_id, package)
        index = bisect.bisect_right(keys, self.at(version))
        return values[index] if index < len(values) else None

    def make_plan(self, day: int, slots: int) -> list[dict]:
        """The day's upgrades under §14's starting policy, which satisfies §1 rules 3 and 4."""
        candidates = []
        for deployment_id, held in self.exposures.items():
            deployment = self.deployments[deployment_id]
            if day % 7 not in deployment["windows"]:
                continue
            for advisory_id, episode in held.items():
                target = self.closing_target(advisory_id, episode["package"],
                                             episode["version"])
                if target is None:
                    continue
                advisory = self.advisories[advisory_id]
                weight = domain.weight(deployment["criticality"], advisory["severity"],
                                       advisory["exploited_day"], day, episode["fix_by"])
                candidates.append((-weight, deployment_id, advisory_id,
                                   episode["package"], target))
        candidates.sort()
        upgrades: list[dict] = []
        done: set[tuple[str, str]] = set()
        for _, deployment_id, _advisory_id, package, target in candidates:
            if len(upgrades) >= slots:
                break
            if (deployment_id, package) in done:
                continue
            done.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": target})
        return upgrades

    # ---- state transfer ------------------------------------------------------------------

    def to_document(self) -> dict:
        """A document from which `from_document` restores this state (§13)."""
        payload = {
            "teams": dict(self.teams),
            "tokens": dict(self.tokens),
            "taken": sorted(self.taken),
            "deployments": {key: {"team_id": one["team_id"],
                                  "criticality": one["criticality"],
                                  "windows": list(one["windows"]),
                                  "packages": dict(one["packages"]),
                                  "last_scan_day": one["last_scan_day"]}
                            for key, one in self.deployments.items()},
            "releases": {key: list(one) for key, one in self.releases.items()},
            "advisories": {key: self.advisory_record(key) for key in self.advisories},
            "exposures": {key: {a: dict(one) for a, one in held.items()}
                          for key, held in self.exposures.items()},
            "plans": {str(day): one for day, one in self.plans.items()},
            "changes": [dict(one) for one in self.changes],
            "highest_day": self.highest_day,
            "idem": [[caller, key, one] for (caller, key), one in self.idem.items()],
            "seq": self.seq,
        }
        return {"format": FORMAT, "version": DOCUMENT_VERSION, "payload": payload,
                "digest": digest(payload)}

    def from_document(self, document) -> None:
        """Restore a document this service produced. Raises before changing anything."""
        if not isinstance(document, dict):
            raise validation("an import must be a JSON object")
        if document.get("format") != FORMAT or document.get("version") != DOCUMENT_VERSION:
            raise validation("this is not an export of this service")
        payload = document.get("payload")
        if not isinstance(payload, dict):
            raise validation("the export has no payload")
        if document.get("digest") != digest(payload):
            raise validation("the export's digest does not match its payload")
        fresh = State()
        fresh._load_payload(payload)
        self.__dict__.update(fresh.__dict__)

    def _load_payload(self, payload: dict) -> None:  # pylint: disable=too-many-branches,too-many-statements,too-many-locals
        """Validate and install an export's payload.

        Validation is total: every field the install below reads is checked here
        first, so a malformed document is refused with `422 validation_failed` and
        never raises. Nothing is installed until the whole payload has passed.
        """

        def need(name, kind):
            if name not in payload:
                raise validation(f"the export has no {name}")
            value = payload[name]
            if not isinstance(value, kind):
                raise validation(f"the export's {name} is malformed")
            return value

        def field(one, name, what):
            """A required field of a nested object, present or refused."""
            if not isinstance(one, dict) or name not in one:
                raise validation(f"the export's {what} is malformed")
            return one[name]

        def text_field(one, name, what):
            value = field(one, name, what)
            if not isinstance(value, str):
                raise validation(f"the export's {what} is malformed")
            return value

        def int_field(one, name, what, low=None, high=None):
            value = field(one, name, what)
            if not is_int(value):
                raise validation(f"the export's {what} is malformed")
            if low is not None and value < low:
                raise validation(f"the export's {what} is malformed")
            if high is not None and value > high:
                raise validation(f"the export's {what} is malformed")
            return value

        teams = need("teams", dict)
        tokens = need("tokens", dict)
        taken = need("taken", list)
        deployments = need("deployments", dict)
        releases = need("releases", dict)
        advisories = need("advisories", dict)
        exposures = need("exposures", dict)
        plans = need("plans", dict)
        changes = need("changes", list)
        idem = need("idem", list)
        highest_day = payload.get("highest_day")
        if not is_int(highest_day) or highest_day < 0:
            raise validation("the export's highest_day is malformed")
        if not is_int(payload.get("seq")) or payload["seq"] < 0:
            raise validation("the export's seq is malformed")

        for team_id, token in teams.items():
            validate.identifier(team_id, "team_id")
            validate.text(token, "token")
            if tokens.get(token) != team_caller(team_id):
                raise validation("the export's teams and tokens disagree")
        for token, caller in tokens.items():
            validate.text(token, "token")
            if not isinstance(caller, str) or not caller:
                raise validation("the export's tokens are malformed")
            if caller.startswith("team:"):
                if caller[len("team:"):] not in teams:
                    raise validation("the export names a team it does not list")
            elif caller not in (FEED, SCANNER, OPS):
                raise validation("the export names an unknown caller")
        for token in taken:
            validate.text(token, "token")
        if not set(tokens) <= set(taken):
            raise validation("the export's token history is incomplete")

        for deployment_id, one in deployments.items():
            validate.identifier(deployment_id, "deployment_id")
            validate.mapping(one, "a deployment",
                             ("team_id", "criticality", "windows", "packages",
                              "last_scan_day"))
            if text_field(one, "team_id", "deployments") not in teams:
                raise validation("the export names a team it does not list")
            int_field(one, "criticality", "deployments", 1, 5)
            validate.windows(field(one, "windows", "deployments"))
            packages = field(one, "packages", "deployments")
            if not isinstance(packages, dict):
                raise validation("the export's deployments are malformed")
            for package, version in packages.items():
                validate.package_name(package)
                parse_version(version)
            last = field(one, "last_scan_day", "deployments")
            if last is not None and (not is_int(last) or last < 0):
                raise validation("the export's last_scan_day is malformed")

        for package, versions in releases.items():
            validate.package_name(package)
            if not isinstance(versions, list) or not versions:
                raise validation("the export's releases are malformed")
            for version in versions:
                parse_version(version)
            if len(set(versions)) != len(versions):
                raise validation("the export repeats a release")

        for advisory_id, one in advisories.items():
            validate.identifier(advisory_id, "advisory_id")
            if not isinstance(one, dict) or one.get("advisory_id") != advisory_id:
                raise validation("the export's advisories are malformed")
            validate.mapping(one, "an advisory",
                             ("advisory_id", "package", "ranges", "severity",
                              "likelihood", "published_day", "exploited_day"))
            validate.package_name(field(one, "package", "advisories"))
            ranges = field(one, "ranges", "advisories")
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                raise validation("the export's ranges are malformed")
            for span in ranges:
                validate.mapping(span, "a range", ("introduced", "fixed"))
                introduced = field(span, "introduced", "ranges")
                fixed = field(span, "fixed", "ranges")
                low = None if introduced is None else parse_version(introduced)
                high = None if fixed is None else parse_version(fixed)
                if low is not None and high is not None and low >= high:
                    raise validation("the export's ranges are malformed")
            int_field(one, "severity", "advisories", 0, 100)
            int_field(one, "likelihood", "advisories", 0, 1000)
            int_field(one, "published_day", "advisories", 0)
            exploited = field(one, "exploited_day", "advisories")
            if exploited is not None and (not is_int(exploited) or exploited < 0):
                raise validation("the export's exploited_day is malformed")

        for deployment_id, held in exposures.items():
            if deployment_id not in deployments or not isinstance(held, dict):
                raise validation("the export's exposures are malformed")
            for advisory_id, episode in held.items():
                if advisory_id not in advisories:
                    raise validation("the export's exposures are malformed")
                validate.mapping(episode, "an exposure",
                                 ("package", "version", "opened_day", "fix_by"))
                validate.package_name(field(episode, "package", "exposures"))
                parse_version(field(episode, "version", "exposures"))
                int_field(episode, "opened_day", "exposures", 0)
                int_field(episode, "fix_by", "exposures", 0)

        for day, plan in plans.items():
            if not isinstance(day, str) or not day.isdigit():
                raise validation("the export's plans are malformed")
            if not isinstance(plan, dict):
                raise validation("the export's plans are malformed")
            validate.mapping(plan, "a plan", ("day", "slots", "upgrades"))
            if int_field(plan, "day", "plans") != int(day):
                raise validation("the export's plans are malformed")
            int_field(plan, "slots", "plans", 0, 1000)
            upgrades = field(plan, "upgrades", "plans")
            if not isinstance(upgrades, list):
                raise validation("the export's plans are malformed")
            for upgrade in upgrades:
                validate.mapping(upgrade, "an upgrade",
                                 ("deployment_id", "package", "version"))
                if text_field(upgrade, "deployment_id", "upgrades") not in deployments:
                    raise validation("the export's plans name an unknown deployment")
                validate.package_name(text_field(upgrade, "package", "upgrades"))
                parse_version(text_field(upgrade, "version", "upgrades"))

        for one in changes:
            if not isinstance(one, dict):
                raise validation("the export's changes are malformed")
            validate.mapping(one, "a change",
                             ("deployment_id", "day", "criticality", "windows"))
            if text_field(one, "deployment_id", "changes") not in deployments:
                raise validation("the export's changes are malformed")
            int_field(one, "day", "changes", 0)
            int_field(one, "criticality", "changes", 1, 5)
            validate.windows(field(one, "windows", "changes"))

        for one in idem:
            if not isinstance(one, list) or len(one) != 3:
                raise validation("the export's cached responses are malformed")
            caller, key, entry = one
            if not isinstance(caller, str) or not caller:
                raise validation("the export's cached responses are malformed")
            if not isinstance(key, str) or not key:
                raise validation("the export's cached responses are malformed")
            if not isinstance(entry, dict):
                raise validation("the export's cached responses are malformed")
            validate.mapping(entry, "a cached response",
                             ("path", "body", "status", "response"))
            path = text_field(entry, "path", "cached responses")
            if not path.startswith("/"):
                raise validation("the export's cached responses are malformed")
            text_field(entry, "body", "cached responses")
            status = int_field(entry, "status", "cached responses", 100, 599)
            response = field(entry, "response", "cached responses")
            if not isinstance(response, dict):
                raise validation("the export's cached responses are malformed")
            if status == 204:
                raise validation("the export's cached responses are malformed")

        # install: nothing above this line has changed the state
        self.teams = dict(teams)
        self.tokens = dict(tokens)
        self.taken = set(taken)
        self.highest_day = highest_day
        self.seq = payload["seq"]
        self.changes = [dict(one) for one in changes]
        for deployment_id, one in deployments.items():
            self.deployments[deployment_id] = {
                "team_id": one["team_id"], "criticality": one["criticality"],
                "windows": list(one["windows"]), "packages": dict(one["packages"]),
                "last_scan_day": one["last_scan_day"]}
            for package in one["packages"]:
                self.deployments_by_package.setdefault(package, set()).add(deployment_id)
        for package, versions in releases.items():
            self.releases[package] = list(versions)
            self.release_set[package] = set(versions)
            self.release_gen[package] = len(versions)
        for advisory_id, one in advisories.items():
            self.advisories[advisory_id] = dict(one)
            self.by_package.setdefault(one["package"], []).append(advisory_id)
        for deployment_id, held in exposures.items():
            self.exposures[deployment_id] = {a: dict(one) for a, one in held.items()}
        for day, plan in plans.items():
            self.plans[int(day)] = {"day": int(day), "slots": plan["slots"],
                                    "upgrades": [dict(one) for one in plan["upgrades"]]}
        for caller, key, entry in idem:
            self.idem[(caller, key)] = dict(entry)
        self._sorted = None
