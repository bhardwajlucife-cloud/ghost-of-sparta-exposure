"""The service's state and the rules that change it (stage 2).

A package is its ecosystem and its name together, so every map here is keyed by
`(ecosystem, package)`. Versions are compared in their ecosystem's order, and two
versions are the same version when that order says so, however they are written.
Nothing in this module knows about HTTP.
"""
from __future__ import annotations

import bisect
import hashlib
import json

from . import domain, validate, versions
from .errors import validation
from .validate import is_int

FORMAT_V1 = "exposure/stage-1"
FORMAT_V2 = "exposure/stage-2"
DOCUMENT_VERSION = 2
PLAIN = "plain"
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


def key_text(key: tuple[str, str]) -> str:
    """A package key as one string, for log records."""
    return f"{key[0]}/{key[1]}"


def parse_key(text: str) -> tuple[str, str]:
    """A package key from `key_text`."""
    ecosystem, _, package = text.partition("/")
    return (ecosystem, package)


class State:
    """Everything the service knows, and the operations that change it."""

    def __init__(self):
        self.teams: dict[str, str] = {}            # team_id -> the token it holds now
        self.tokens: dict[str, str] = {}           # token -> caller key
        self.taken: set[str] = set()               # every token any caller has held
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple, list[str]] = {}  # package -> versions, in release order
        self.release_set: dict[tuple, set] = {}     # package -> versions, as written
        self.advisories: dict[str, dict] = {}
        self.exposures: dict[str, dict] = {}       # deployment -> {advisory: episode}
        self.plans: dict[int, dict] = {}
        self.changes: list[dict] = []
        self.yanks: dict[tuple, list[str]] = {}    # package -> yanked versions, as written
        self.yank_orders: dict[tuple, set] = {}    # package -> yanked versions, as orders
        self.freezes: list[dict] = []
        self.highest_day = 0
        self.idem: dict[tuple[str, str], dict] = {}
        self.seq = 0
        # derived indexes, rebuilt from the above
        self.by_package: dict[tuple, list[str]] = {}
        self.deployments_by_package: dict[tuple, set[str]] = {}
        self.release_gen: dict[tuple, int] = {}
        self._ranges: dict[str, list] = {}
        self._closers: dict[tuple, tuple] = {}
        self._sorted: list[tuple[str, str]] | None = None
        self._orders: dict[tuple, tuple] = {}
        self._inside: dict[tuple, bool] = {}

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

    # ---- releases, advisories, yanks -----------------------------------------------------

    def apply_release(self, key: tuple, version: str, day: int) -> None:
        """Publish a release (§6)."""
        self.releases.setdefault(key, []).append(version)
        self.release_set.setdefault(key, set()).add(version)
        self.release_gen[key] = self.release_gen.get(key, 0) + 1
        self._bump(day)

    def apply_advisory(self, advisory: dict, day: int) -> None:
        """Publish an advisory and open the exposures it creates (§7, §9)."""
        advisory_id = advisory["advisory_id"]
        self.advisories[advisory_id] = dict(advisory)
        key = (advisory["ecosystem"], advisory["package"])
        self.by_package.setdefault(key, []).append(advisory_id)
        self._ranges.pop(advisory_id, None)
        self._bump(day)
        for deployment_id in sorted(self.deployments_by_package.get(key, ())):
            self._recompute(deployment_id, day)

    def apply_exploited(self, advisory_id: str, day: int) -> None:
        """Flag an advisory exploited (§7)."""
        self.advisories[advisory_id]["exploited_day"] = day
        self._bump(day)

    def apply_yank(self, key: tuple, version: str, day: int) -> None:
        """Yank a release: no plan may move to it from now on (stage 2, "Yanked releases")."""
        self.yanks.setdefault(key, []).append(version)
        self.yank_orders.setdefault(key, set()).add(self.at(key, version))
        self.release_gen[key] = self.release_gen.get(key, 0) + 1
        self._bump(day)

    def yanked(self, key: tuple, version: str) -> bool:
        """Whether a version of a package has been yanked."""
        gone = self.yank_orders.get(key)
        return bool(gone) and self.at(key, version) in gone

    def released(self, key: tuple, version: str) -> bool:
        """Whether a version of a package has been released, however it is written."""
        return any(self.at(key, one) == self.at(key, version)
                   for one in self.release_set.get(key, ()))

    def released_spelling(self, key: tuple, version: str) -> str | None:
        """The text a release was published with, for a version written another way."""
        at = self.at(key, version)
        for one in self.releases.get(key, ()):
            if self.at(key, one) == at:
                return one
        return None

    # ---- deployments ---------------------------------------------------------------------

    def apply_scan(self, deployment_id: str, day: int, packages: dict) -> None:
        """Replace what a deployment runs and recompute its exposures (§8, §9)."""
        deployment = self.deployments[deployment_id]
        for key in deployment["packages"]:
            holders = self.deployments_by_package.get(key)
            if holders is not None:
                holders.discard(deployment_id)
        deployment["packages"] = dict(packages)
        for key in packages:
            self.deployments_by_package.setdefault(key, set()).add(deployment_id)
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

    def apply_freeze(self, deployment_id: str, start: int, until: int, day: int) -> None:
        """Freeze a deployment from `start` to `until` (stage 2, "Freezes")."""
        self.freezes.append({"deployment_id": deployment_id, "from": start,
                             "until": until, "day": day})
        self._bump(day)

    def frozen_on(self, deployment_id: str, day: int) -> bool:
        """Whether a deployment is frozen on `day`."""
        return any(one["deployment_id"] == deployment_id and one["from"] <= day <= one["until"]
                   for one in self.freezes)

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

    # ---- versions ------------------------------------------------------------------------

    def at(self, key: tuple, version: str) -> tuple:
        """A version of a package as the tuple its ecosystem sorts by, cached."""
        found = self._orders.get((key[0], version))
        if found is None:
            found = self._orders[(key[0], version)] = versions.order(key[0], version)
        return found

    def _range_tuples(self, advisory_id: str) -> list:
        cached = self._ranges.get(advisory_id)
        if cached is None:
            ecosystem = self.advisories[advisory_id]["ecosystem"]
            cached = [(None if one["introduced"] is None
                       else versions.order(ecosystem, one["introduced"]),
                       None if one["fixed"] is None
                       else versions.order(ecosystem, one["fixed"]))
                      for one in self.advisories[advisory_id]["ranges"]]
            self._ranges[advisory_id] = cached
        return cached

    def covers(self, advisory_id: str, ecosystem: str, version: str) -> bool:
        """Whether a version lies inside any of an advisory's ranges (§3), cached."""
        cache_key = (advisory_id, ecosystem, version)
        found = self._inside.get(cache_key)
        if found is None:
            at = versions.order(ecosystem, version)
            found = any((low is None or at >= low) and (high is None or at < high)
                        for low, high in self._range_tuples(advisory_id))
            self._inside[cache_key] = found
        return found

    # ---- exposures -----------------------------------------------------------------------

    def _recompute(self, deployment_id: str, day: int) -> None:
        """Open, update and close a deployment's exposures (§1 rule 2, §9)."""
        deployment = self.deployments[deployment_id]
        held = self.exposures.setdefault(deployment_id, {})
        holding: dict[str, tuple] = {}
        for key, version in deployment["packages"].items():
            for advisory_id in self.by_package.get(key, ()):
                if self.covers(advisory_id, key[0], version):
                    holding[advisory_id] = (key, version)
        changed = False
        for advisory_id in [one for one in held if one not in holding]:
            del held[advisory_id]
            changed = True
        for advisory_id, (key, version) in holding.items():
            episode = held.get(advisory_id)
            if episode is None:
                held[advisory_id] = {
                    "ecosystem": key[0], "package": key[1], "version": version,
                    "opened_day": day,
                    "fix_by": domain.fix_by(day, self.advisories[advisory_id]["severity"])}
                changed = True
            elif episode["version"] != version or episode["package"] != key[1] \
                    or episode["ecosystem"] != key[0]:
                episode["ecosystem"] = key[0]
                episode["package"] = key[1]
                episode["version"] = version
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
                "ecosystem": episode["ecosystem"], "package": episode["package"],
                "version": episode["version"],
                "opened_day": episode["opened_day"], "fix_by": episode["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": self.highest_day > episode["fix_by"]}

    def exposure_rows(self, deployment_id: str | None = None, team_id: str | None = None,
                      ecosystem: str | None = None,
                      after: tuple[str, str] | None = None,
                      limit: int = 100) -> tuple[list, bool]:
        """A page of open exposures (§9): `deployment_id` order, then `advisory_id`."""
        pairs = self.sorted_pairs()
        if deployment_id is not None:
            pairs = [one for one in pairs if one[0] == deployment_id]
        elif team_id is not None:
            pairs = [one for one in pairs
                     if self.deployments[one[0]]["team_id"] == team_id]
        if ecosystem is not None:
            pairs = [one for one in pairs
                     if self.exposures[one[0]][one[1]]["ecosystem"] == ecosystem]
        start = 0 if after is None else bisect.bisect_right(pairs, after)
        stop = start + limit
        return ([self.exposure_row(d, a) for d, a in pairs[start:stop]],
                len(pairs) > stop)

    # ---- views ---------------------------------------------------------------------------

    def deployment_record(self, deployment_id: str) -> dict:
        """A deployment as §8 shows it, packages in ecosystem then name order."""
        deployment = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": list(deployment["windows"]),
                "packages": [{"ecosystem": key[0], "package": key[1], "version": version}
                             for key, version in sorted(deployment["packages"].items())],
                "last_scan_day": deployment["last_scan_day"]}

    def advisory_record(self, advisory_id: str) -> dict:
        """An advisory as §7 shows it."""
        advisory = self.advisories[advisory_id]
        return {"advisory_id": advisory_id, "ecosystem": advisory["ecosystem"],
                "package": advisory["package"],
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

    def _closing_versions(self, advisory_id: str, key: tuple) -> tuple[list, list]:
        """Released, unyanked versions of a package outside every range of the advisory."""
        generation = self.release_gen.get(key, 0)
        cached = self._closers.get((advisory_id, key))
        if cached is not None and cached[0] == generation:
            return cached[1], cached[2]
        orders, texts = [], []
        for text in self.releases.get(key, ()):
            if self.yanked(key, text) or self.covers(advisory_id, key[0], text):
                continue
            orders.append(self.at(key, text))
            texts.append(text)
        order = sorted(range(len(orders)), key=orders.__getitem__)
        orders = [orders[index] for index in order]
        texts = [texts[index] for index in order]
        self._closers[(advisory_id, key)] = (generation, orders, texts)
        return orders, texts

    def _pick_target(self, advisory_id: str, key: tuple, running: str,
                     groups: set, used: int, slots: int):
        """The oldest closing target whose incremental cost fits, or None."""
        orders, texts = self._closing_versions(advisory_id, key)
        start = bisect.bisect_right(orders, self.at(key, running))
        for index in range(start, len(texts)):
            if key[0] == PLAIN:
                cost, group = 1, None
            else:
                group = (key[0], key[1], orders[index])
                cost = 0 if group in groups else 1
            if used + cost <= slots:
                return texts[index], cost, group
        return None

    def make_plan(self, day: int, slots: int) -> list[dict]:
        """The day's upgrades: slot-maximal under stage 2's "Plans" and §14's policy."""
        candidates = []
        for deployment_id, held in self.exposures.items():
            deployment = self.deployments[deployment_id]
            if day % 7 not in deployment["windows"]:
                continue
            if self.frozen_on(deployment_id, day):
                continue
            for advisory_id, episode in held.items():
                advisory = self.advisories[advisory_id]
                weight = domain.weight(deployment["criticality"], advisory["severity"],
                                       advisory["exploited_day"], day, episode["fix_by"])
                candidates.append((-weight, deployment_id, advisory_id))
        candidates.sort()
        upgrades: list[dict] = []
        done: set[tuple] = set()
        groups: set[tuple] = set()
        used = 0
        for _, deployment_id, advisory_id in candidates:
            episode = self.exposures[deployment_id][advisory_id]
            key = (episode["ecosystem"], episode["package"])
            if (deployment_id, key) in done:
                continue
            picked = self._pick_target(advisory_id, key, episode["version"],
                                       groups, used, slots)
            if picked is None:
                continue
            text, cost, group = picked
            used += cost
            if group is not None:
                groups.add(group)
            done.add((deployment_id, key))
            upgrades.append({"deployment_id": deployment_id, "ecosystem": key[0],
                             "package": key[1], "version": text})
        return upgrades

    # ---- state transfer ------------------------------------------------------------------

    def to_document(self) -> dict:
        """A stage-2 document from which `from_document` restores this state (§13)."""
        payload = {
            "teams": dict(self.teams),
            "tokens": dict(self.tokens),
            "taken": sorted(self.taken),
            "deployments": {key: {"team_id": one["team_id"],
                                  "criticality": one["criticality"],
                                  "windows": list(one["windows"]),
                                  "packages": [{"ecosystem": k[0], "package": k[1],
                                                "version": v}
                                               for k, v in sorted(one["packages"].items())],
                                  "last_scan_day": one["last_scan_day"]}
                            for key, one in self.deployments.items()},
            "releases": [{"ecosystem": key[0], "package": key[1], "version": version}
                         for key, ones in self.releases.items() for version in ones],
            "advisories": {key: self.advisory_record(key) for key in self.advisories},
            "exposures": {key: {a: dict(one) for a, one in held.items()}
                          for key, held in self.exposures.items()},
            "plans": {str(day): one for day, one in self.plans.items()},
            "changes": [dict(one) for one in self.changes],
            "yanks": [{"ecosystem": key[0], "package": key[1], "version": version}
                      for key, ones in self.yanks.items() for version in ones],
            "freezes": [dict(one) for one in self.freezes],
            "highest_day": self.highest_day,
            "idem": [[caller, key, one] for (caller, key), one in self.idem.items()],
            "seq": self.seq,
        }
        return {"format": FORMAT_V2, "version": DOCUMENT_VERSION, "payload": payload,
                "digest": digest(payload)}

    def from_document(self, document) -> None:
        """Restore a document this service produced, stage 1 or stage 2."""
        if not isinstance(document, dict):
            raise validation("an import must be a JSON object")
        payload = document.get("payload")
        if not isinstance(payload, dict):
            raise validation("the export has no payload")
        if document.get("digest") != digest(payload):
            raise validation("the export's digest does not match its payload")
        stage = document.get("format")
        if stage == FORMAT_V1 and document.get("version") == 1:
            fresh = State()
            fresh._load_v1(payload)
        elif stage == FORMAT_V2 and document.get("version") == DOCUMENT_VERSION:
            fresh = State()
            fresh._load_v2(payload)
        else:
            raise validation("this is not an export of this service")
        self.__dict__.update(fresh.__dict__)

    # ---- import: shared helpers ----------------------------------------------------------

    @staticmethod
    def _need(payload: dict, name: str, kind):
        if name not in payload:
            raise validation(f"the export has no {name}")
        value = payload[name]
        if not isinstance(value, kind):
            raise validation(f"the export's {name} is malformed")
        return value

    @staticmethod
    def _field(one, name: str, what: str):
        if not isinstance(one, dict) or name not in one:
            raise validation(f"the export's {what} is malformed")
        return one[name]

    @classmethod
    def _text_field(cls, one, name: str, what: str) -> str:
        value = cls._field(one, name, what)
        if not isinstance(value, str):
            raise validation(f"the export's {what} is malformed")
        return value

    @classmethod
    def _int_field(cls, one, name: str, what: str, low=None, high=None) -> int:
        value = cls._field(one, name, what)
        if not is_int(value) or (low is not None and value < low) \
                or (high is not None and value > high):
            raise validation(f"the export's {what} is malformed")
        return value

    def _load_common(self, payload: dict):
        """The parts both formats share: teams, tokens, deployments, advisories, plans."""
        teams = self._need(payload, "teams", dict)
        tokens = self._need(payload, "tokens", dict)
        taken = self._need(payload, "taken", list)
        deployments = self._need(payload, "deployments", dict)
        advisories = self._need(payload, "advisories", dict)
        plans = self._need(payload, "plans", dict)
        changes = self._need(payload, "changes", list)
        idem = self._need(payload, "idem", list)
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
            if self._text_field(one, "team_id", "deployments") not in teams:
                raise validation("the export names a team it does not list")
            self._int_field(one, "criticality", "deployments", 1, 5)
            validate.windows(self._field(one, "windows", "deployments"))
            last = self._field(one, "last_scan_day", "deployments")
            if last is not None and (not is_int(last) or last < 0):
                raise validation("the export's last_scan_day is malformed")

        for advisory_id, one in advisories.items():
            validate.identifier(advisory_id, "advisory_id")
            if not isinstance(one, dict) or one.get("advisory_id") != advisory_id:
                raise validation("the export's advisories are malformed")
            validate.mapping(one, "an advisory",
                             ("advisory_id", "ecosystem", "package", "ranges", "severity",
                              "likelihood", "published_day", "exploited_day"))
            ecosystem = validate.ecosystem(self._field(one, "ecosystem", "advisories"))
            validate.package_name(self._field(one, "package", "advisories"))
            ranges = self._field(one, "ranges", "advisories")
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                raise validation("the export's ranges are malformed")
            for span in ranges:
                validate.mapping(span, "a range", ("introduced", "fixed"))
                low = self._field(span, "introduced", "ranges")
                high = self._field(span, "fixed", "ranges")
                low_at = None if low is None else self._version(ecosystem, low, "ranges")
                high_at = None if high is None else self._version(ecosystem, high, "ranges")
                if low_at is not None and high_at is not None and low_at >= high_at:
                    raise validation("the export's ranges are malformed")
            self._int_field(one, "severity", "advisories", 0, 100)
            self._int_field(one, "likelihood", "advisories", 0, 1000)
            self._int_field(one, "published_day", "advisories", 0)
            exploited = self._field(one, "exploited_day", "advisories")
            if exploited is not None and (not is_int(exploited) or exploited < 0):
                raise validation("the export's exploited_day is malformed")

        for day, plan in plans.items():
            if not isinstance(day, str) or not day.isdigit():
                raise validation("the export's plans are malformed")
            if not isinstance(plan, dict):
                raise validation("the export's plans are malformed")
            validate.mapping(plan, "a plan", ("day", "slots", "upgrades"))
            if self._int_field(plan, "day", "plans") != int(day):
                raise validation("the export's plans are malformed")
            self._int_field(plan, "slots", "plans", 0, 1000)
            upgrades = self._field(plan, "upgrades", "plans")
            if not isinstance(upgrades, list):
                raise validation("the export's plans are malformed")
            for upgrade in upgrades:
                validate.mapping(upgrade, "an upgrade",
                                 ("deployment_id", "ecosystem", "package", "version"))
                if self._text_field(upgrade, "deployment_id", "upgrades") not in deployments:
                    raise validation("the export's plans name an unknown deployment")
                ecosystem = validate.ecosystem(self._field(upgrade, "ecosystem", "upgrades"))
                validate.package_name(self._field(upgrade, "package", "upgrades"))
                self._version(ecosystem, self._field(upgrade, "version", "upgrades"),
                              "upgrades")

        for one in changes:
            if not isinstance(one, dict):
                raise validation("the export's changes are malformed")
            validate.mapping(one, "a change",
                             ("deployment_id", "day", "criticality", "windows"))
            if self._text_field(one, "deployment_id", "changes") not in deployments:
                raise validation("the export's changes are malformed")
            self._int_field(one, "day", "changes", 0)
            self._int_field(one, "criticality", "changes", 1, 5)
            validate.windows(self._field(one, "windows", "changes"))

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
            path = self._text_field(entry, "path", "cached responses")
            if not path.startswith("/"):
                raise validation("the export's cached responses are malformed")
            self._text_field(entry, "body", "cached responses")
            status = self._int_field(entry, "status", "cached responses", 100, 599)
            if not isinstance(self._field(entry, "response", "cached responses"), dict):
                raise validation("the export's cached responses are malformed")
            if status == 204:
                raise validation("the export's cached responses are malformed")

        return {"teams": teams, "tokens": tokens, "taken": taken,
                "deployments": deployments, "advisories": advisories, "plans": plans,
                "changes": changes, "idem": idem, "highest_day": highest_day,
                "seq": payload["seq"]}

    @staticmethod
    def _version(ecosystem: str, text, what: str) -> tuple:
        """A version of `ecosystem`, or a refusal."""
        if not isinstance(text, str):
            raise validation(f"the export's {what} is malformed")
        try:
            return versions.order(ecosystem, text)
        except ValueError:
            raise validation(f"the export's {what} is malformed") from None

    def _install_common(self, common: dict) -> None:
        """Install the parts both formats share."""
        self.teams = dict(common["teams"])
        self.tokens = dict(common["tokens"])
        self.taken = set(common["taken"])
        self.highest_day = common["highest_day"]
        self.seq = common["seq"]
        self.changes = [dict(one) for one in common["changes"]]
        for advisory_id, one in common["advisories"].items():
            self.advisories[advisory_id] = dict(one)
            self.by_package.setdefault((one["ecosystem"], one["package"]), []).append(
                advisory_id)
        for day, plan in common["plans"].items():
            self.plans[int(day)] = {"day": int(day), "slots": plan["slots"],
                                    "upgrades": [dict(one) for one in plan["upgrades"]]}
        for caller, key, entry in common["idem"]:
            self.idem[(caller, key)] = dict(entry)
        self._sorted = None

    def _install_deployments(self, deployments: dict, packages_of) -> None:
        """Install deployments, with `packages_of` giving each one's package map."""
        for deployment_id, one in deployments.items():
            packages = packages_of(one)
            self.deployments[deployment_id] = {
                "team_id": one["team_id"], "criticality": one["criticality"],
                "windows": list(one["windows"]), "packages": packages,
                "last_scan_day": one["last_scan_day"]}
            for key in packages:
                self.deployments_by_package.setdefault(key, set()).add(deployment_id)

    # ---- import: stage 2 -----------------------------------------------------------------

    def _load_v2(self, payload: dict) -> None:  # pylint: disable=too-many-branches
        """Validate and install a stage-2 payload. Nothing is installed until it passes."""
        common = self._load_common(payload)
        deployments = common["deployments"]
        releases = self._need(payload, "releases", list)
        exposures = self._need(payload, "exposures", dict)
        yanks = self._need(payload, "yanks", list)
        freezes = self._need(payload, "freezes", list)

        for one in releases:
            validate.mapping(one, "a release", ("ecosystem", "package", "version"))
            ecosystem = validate.ecosystem(self._field(one, "ecosystem", "releases"))
            validate.package_name(self._field(one, "package", "releases"))
            self._version(ecosystem, self._field(one, "version", "releases"), "releases")

        # a yank names a release, so the releases must be known before the yanks are checked
        released: dict[tuple, set] = {}
        for one in releases:
            key = (one["ecosystem"], one["package"])
            released.setdefault(key, set()).add(self.at(key, one["version"]))
        for one in yanks:
            validate.mapping(one, "a yank", ("ecosystem", "package", "version"))
            ecosystem = validate.ecosystem(self._field(one, "ecosystem", "yanks"))
            package = validate.package_name(self._field(one, "package", "yanks"))
            at = self._version(ecosystem, self._field(one, "version", "yanks"), "yanks")
            if at not in released.get((ecosystem, package), ()):
                raise validation("the export yanks a version it does not release")

        for one in freezes:
            validate.mapping(one, "a freeze",
                             ("deployment_id", "from", "until", "day"))
            if self._text_field(one, "deployment_id", "freezes") not in deployments:
                raise validation("the export's freezes name an unknown deployment")
            start = self._int_field(one, "from", "freezes", 0)
            until = self._int_field(one, "until", "freezes", 0)
            if until < start:
                raise validation("the export's freezes are malformed")
            self._int_field(one, "day", "freezes", 0)

        for deployment_id, one in deployments.items():
            packages = self._field(one, "packages", "deployments")
            if not isinstance(packages, list):
                raise validation("the export's deployments are malformed")
            seen = set()
            for entry in packages:
                validate.mapping(entry, "a package", ("ecosystem", "package", "version"))
                ecosystem = validate.ecosystem(self._field(entry, "ecosystem", "deployments"))
                package = validate.package_name(self._field(entry, "package", "deployments"))
                self._version(ecosystem, self._field(entry, "version", "deployments"),
                              "deployments")
                if (ecosystem, package) in seen:
                    raise validation("the export repeats a package")
                seen.add((ecosystem, package))

        for deployment_id, held in exposures.items():
            if deployment_id not in deployments or not isinstance(held, dict):
                raise validation("the export's exposures are malformed")
            for advisory_id, episode in held.items():
                if advisory_id not in common["advisories"]:
                    raise validation("the export's exposures are malformed")
                validate.mapping(episode, "an exposure",
                                 ("ecosystem", "package", "version", "opened_day", "fix_by"))
                ecosystem = validate.ecosystem(self._field(episode, "ecosystem", "exposures"))
                validate.package_name(self._field(episode, "package", "exposures"))
                self._version(ecosystem, self._field(episode, "version", "exposures"),
                              "exposures")
                self._int_field(episode, "opened_day", "exposures", 0)
                self._int_field(episode, "fix_by", "exposures", 0)

        # install
        self._install_common(common)
        self._install_deployments(
            deployments,
            lambda one: {(entry["ecosystem"], entry["package"]): entry["version"]
                         for entry in one["packages"]})
        for one in releases:
            key = (one["ecosystem"], one["package"])
            self.releases.setdefault(key, []).append(one["version"])
            self.release_set.setdefault(key, set()).add(one["version"])
        for key, ones in self.releases.items():
            self.release_gen[key] = len(ones)
        for one in yanks:
            key = (one["ecosystem"], one["package"])
            self.yanks.setdefault(key, []).append(one["version"])
            self.yank_orders.setdefault(key, set()).add(self.at(key, one["version"]))
        for one in freezes:
            self.freezes.append(dict(one))
        for deployment_id, held in exposures.items():
            self.exposures[deployment_id] = {a: dict(one) for a, one in held.items()}
        self._sorted = None

    # ---- import: stage 1 -----------------------------------------------------------------

    def _load_v1(self, payload: dict) -> None:  # pylint: disable=too-many-branches
        """Validate and install a stage-1 payload: every package is in `plain`."""
        common = self._load_common_v1(payload)
        deployments = common["deployments"]
        releases = self._need(payload, "releases", dict)
        exposures = self._need(payload, "exposures", dict)

        for package, ones in releases.items():
            validate.package_name(package)
            if not isinstance(ones, list) or not ones:
                raise validation("the export's releases are malformed")
            for version in ones:
                self._version(PLAIN, version, "releases")
            if len(set(ones)) != len(ones):
                raise validation("the export repeats a release")

        for deployment_id, one in deployments.items():
            packages = self._field(one, "packages", "deployments")
            if not isinstance(packages, dict):
                raise validation("the export's deployments are malformed")
            for package, version in packages.items():
                validate.package_name(package)
                self._version(PLAIN, version, "deployments")

        for deployment_id, held in exposures.items():
            if deployment_id not in deployments or not isinstance(held, dict):
                raise validation("the export's exposures are malformed")
            for advisory_id, episode in held.items():
                if advisory_id not in common["advisories"]:
                    raise validation("the export's exposures are malformed")
                validate.mapping(episode, "an exposure",
                                 ("package", "version", "opened_day", "fix_by"))
                validate.package_name(self._field(episode, "package", "exposures"))
                self._version(PLAIN, self._field(episode, "version", "exposures"), "exposures")
                self._int_field(episode, "opened_day", "exposures", 0)
                self._int_field(episode, "fix_by", "exposures", 0)

        # install
        self._install_common(common)
        self._install_deployments(
            deployments,
            lambda one: {(PLAIN, package): version
                         for package, version in one["packages"].items()})
        for package, ones in releases.items():
            key = (PLAIN, package)
            self.releases[key] = list(ones)
            self.release_set[key] = set(ones)
            self.release_gen[key] = len(ones)
        for deployment_id, held in exposures.items():
            self.exposures[deployment_id] = {
                a: {"ecosystem": PLAIN, "package": one["package"],
                    "version": one["version"], "opened_day": one["opened_day"],
                    "fix_by": one["fix_by"]}
                for a, one in held.items()}
        self._sorted = None

    def _load_common_v1(self, payload: dict) -> dict:
        """The stage-1 shape of the parts both formats share."""
        teams = self._need(payload, "teams", dict)
        tokens = self._need(payload, "tokens", dict)
        taken = self._need(payload, "taken", list)
        deployments = self._need(payload, "deployments", dict)
        advisories = self._need(payload, "advisories", dict)
        plans = self._need(payload, "plans", dict)
        changes = self._need(payload, "changes", list)
        idem = self._need(payload, "idem", list)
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
            if self._text_field(one, "team_id", "deployments") not in teams:
                raise validation("the export names a team it does not list")
            self._int_field(one, "criticality", "deployments", 1, 5)
            validate.windows(self._field(one, "windows", "deployments"))
            last = self._field(one, "last_scan_day", "deployments")
            if last is not None and (not is_int(last) or last < 0):
                raise validation("the export's last_scan_day is malformed")

        for advisory_id, one in advisories.items():
            validate.identifier(advisory_id, "advisory_id")
            if not isinstance(one, dict) or one.get("advisory_id") != advisory_id:
                raise validation("the export's advisories are malformed")
            validate.mapping(one, "an advisory",
                             ("advisory_id", "package", "ranges", "severity",
                              "likelihood", "published_day", "exploited_day"))
            validate.package_name(self._field(one, "package", "advisories"))
            ranges = self._field(one, "ranges", "advisories")
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                raise validation("the export's ranges are malformed")
            for span in ranges:
                validate.mapping(span, "a range", ("introduced", "fixed"))
                low = self._field(span, "introduced", "ranges")
                high = self._field(span, "fixed", "ranges")
                low_at = None if low is None else self._version(PLAIN, low, "ranges")
                high_at = None if high is None else self._version(PLAIN, high, "ranges")
                if low_at is not None and high_at is not None and low_at >= high_at:
                    raise validation("the export's ranges are malformed")
            self._int_field(one, "severity", "advisories", 0, 100)
            self._int_field(one, "likelihood", "advisories", 0, 1000)
            self._int_field(one, "published_day", "advisories", 0)
            exploited = self._field(one, "exploited_day", "advisories")
            if exploited is not None and (not is_int(exploited) or exploited < 0):
                raise validation("the export's exploited_day is malformed")

        for day, plan in plans.items():
            if not isinstance(day, str) or not day.isdigit():
                raise validation("the export's plans are malformed")
            if not isinstance(plan, dict):
                raise validation("the export's plans are malformed")
            validate.mapping(plan, "a plan", ("day", "slots", "upgrades"))
            if self._int_field(plan, "day", "plans") != int(day):
                raise validation("the export's plans are malformed")
            self._int_field(plan, "slots", "plans", 0, 1000)
            upgrades = self._field(plan, "upgrades", "plans")
            if not isinstance(upgrades, list):
                raise validation("the export's plans are malformed")
            for upgrade in upgrades:
                validate.mapping(upgrade, "an upgrade",
                                 ("deployment_id", "package", "version"))
                if self._text_field(upgrade, "deployment_id", "upgrades") not in deployments:
                    raise validation("the export's plans name an unknown deployment")
                validate.package_name(self._field(upgrade, "package", "upgrades"))
                self._version(PLAIN, self._field(upgrade, "version", "upgrades"), "upgrades")

        for one in changes:
            if not isinstance(one, dict):
                raise validation("the export's changes are malformed")
            validate.mapping(one, "a change",
                             ("deployment_id", "day", "criticality", "windows"))
            if self._text_field(one, "deployment_id", "changes") not in deployments:
                raise validation("the export's changes are malformed")
            self._int_field(one, "day", "changes", 0)
            self._int_field(one, "criticality", "changes", 1, 5)
            validate.windows(self._field(one, "windows", "changes"))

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
            path = self._text_field(entry, "path", "cached responses")
            if not path.startswith("/"):
                raise validation("the export's cached responses are malformed")
            self._text_field(entry, "body", "cached responses")
            status = self._int_field(entry, "status", "cached responses", 100, 599)
            if not isinstance(self._field(entry, "response", "cached responses"), dict):
                raise validation("the export's cached responses are malformed")
            if status == 204:
                raise validation("the export's cached responses are malformed")

        # stage 1's advisories and plans carry no ecosystem: they are `plain`
        advisories = {key: {**one, "ecosystem": PLAIN} for key, one in advisories.items()}
        plans = {day: {**plan, "upgrades": [
            {"deployment_id": one["deployment_id"], "ecosystem": PLAIN,
             "package": one["package"], "version": one["version"]}
            for one in plan["upgrades"]]} for day, plan in plans.items()}
        return {"teams": teams, "tokens": tokens, "taken": taken,
                "deployments": deployments, "advisories": advisories, "plans": plans,
                "changes": changes, "idem": idem, "highest_day": highest_day,
                "seq": payload["seq"]}
