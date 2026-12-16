"""The day's plan: rule 3's atomic requirements and rule 4's set-maximality.

A deployment's upgrades are carried out together, so a candidate upgrade is allowed
only when every requirement of, and on, each upgraded package holds afterwards.
Rule 4 asks for a *set* of upgrades of one deployment, so a single-package greedy
walk is not enough: when single additions stall, a bounded breadth-first search
looks for the smallest bundle that closes an exposure.

Slots are counted across the whole plan, as stage 2 counts them: the upgrades of one
`wren`, `heron` or `crane` package to the same version share a slot on however many
deployments, and each `plain` upgrade takes one of its own.
"""
from __future__ import annotations

import bisect

from . import domain
from .requires import Requirements

PLAIN = "plain"

MAX_BUNDLE = 5          # upgrades in one bundle: enough for a client pair and its library
MAX_STATES = 4000       # states one bundle search may visit, so planning stays under 1 s


class Planner:
    """The starting policy of §14 as stage 3 changes it."""

    def __init__(self, state):
        self.state = state
        self.chosen: dict[str, dict] = {}     # deployment -> {key: version}
        self.order: list[tuple[str, tuple]] = []
        self.groups: set[tuple] = set()       # (ecosystem, package, order) already taken
        self.plain = 0                        # `plain` upgrades already taken
        self.used = 0

    # ---- slots (stage 2, "Plans") --------------------------------------------------------

    def _group(self, key: tuple, version: str) -> tuple:
        return (key[0], key[1], self.state.at(key, version))

    def _incremental(self, local: dict) -> int:
        """The slots `local` would add to the plan as it stands."""
        groups = set()
        plain = 0
        for (ecosystem, package), version in local.items():
            if ecosystem == PLAIN:
                plain += 1
            else:
                groups.add((ecosystem, package,
                            self.state.at((ecosystem, package), version)))
        return len(groups - self.groups) + plain

    def _commit(self, deployment_id: str, local: dict) -> None:
        """Add one deployment's upgrades to the plan and count their slots."""
        mine = self.chosen.setdefault(deployment_id, {})
        for key, version in local.items():
            mine[key] = version
            self.order.append((deployment_id, key))
            if key[0] == PLAIN:
                self.plain += 1
            else:
                self.groups.add(self._group(key, version))
        self.used = len(self.groups) + self.plain

    # ---- rule 3 --------------------------------------------------------------------------

    def broken(self, deployment_id: str, chosen: dict):
        """The first requirement on or of an upgraded package that would not hold.

        Returns `(holder_key, required_key, low, high)`, or None when rule 3 holds.
        """
        state = self.state
        running = dict(state.deployments[deployment_id]["packages"])
        running.update(chosen)
        moved = set(chosen)
        for key, version in running.items():
            for required, low, high in state.requires.of(key, version):
                if key not in moved and required not in moved:
                    continue
                there = running.get(required)
                if there is None or not Requirements.holds(required, there, low, high):
                    return key, required, low, high
        return None

    # ---- candidate versions --------------------------------------------------------------

    def _newer(self, key: tuple, running: dict, chosen: dict) -> list[str]:
        """Released, unyanked versions of `key` newer than the one the deployment runs."""
        state = self.state
        if key not in running or key in chosen:
            return []
        at = state.at(key, running[key])
        found = [text for text in state.releases.get(key, ())
                 if not state.yanked(key, text) and state.at(key, text) > at]
        found.sort(key=lambda text: state.at(key, text))
        return found

    def _closing(self, advisory_id: str, key: tuple, running: dict) -> list[str]:
        """Released, unyanked versions newer than the running one that close the exposure."""
        state = self.state
        if key not in running:
            return []
        orders, texts = state._closing_versions(advisory_id, key)  # pylint: disable=protected-access
        start = bisect.bisect_right(orders, state.at(key, running[key]))
        return texts[start:]

    # ---- one upgrade ---------------------------------------------------------------------

    def add_one(self, deployment_id: str, advisory_id: str, key: tuple,
                slots: int) -> dict | None:
        """The oldest closing version rule 3 allows to join the plan, or None."""
        running = self.state.deployments[deployment_id]["packages"]
        mine = self.chosen.get(deployment_id, {})
        for version in self._closing(advisory_id, key, running):
            local = {key: version}
            if self.used + self._incremental(local) > slots:
                continue
            if self.broken(deployment_id, {**mine, **local}) is None:
                return local
        return None

    # ---- a bundle ------------------------------------------------------------------------

    def bundle(self, deployment_id: str, advisory_id: str, key: tuple,
               slots: int) -> dict | None:
        """The fewest upgrades of one deployment that rule 3 allows and that close it."""
        running = self.state.deployments[deployment_id]["packages"]
        mine = self.chosen.get(deployment_id, {})
        targets = self._closing(advisory_id, key, running)
        if not targets:
            return None
        frontier = [{key: version} for version in targets]
        seen: set = set()
        for _depth in range(1, MAX_BUNDLE + 1):
            following = []
            for local in frontier:
                signature = frozenset(local.items())
                if signature in seen:
                    continue
                seen.add(signature)
                if len(seen) > MAX_STATES:
                    return None
                if self.used + self._incremental(local) > slots:
                    continue
                problem = self.broken(deployment_id, {**mine, **local})
                if problem is None:
                    return local
                holder, required, low, high = problem
                for package, version in self._options(running, mine, local, required,
                                                      holder, low, high):
                    following.append({**local, package: version})
            if not following:
                return None
            frontier = following
        return None

    def _options(self, running: dict, mine: dict, local: dict, required: tuple,
                 holder: tuple, low, high) -> list[tuple]:
        """Ways to mend one broken requirement: move the required package into range, or
        move the package that requires it to any newer release."""
        found = []
        for version in self._newer(required, running, mine):
            if required not in local and Requirements.holds(required, version, low, high):
                found.append((required, version))
        for version in self._newer(holder, running, mine):
            if holder not in local:
                found.append((holder, version))
        return found

    # ---- the walk ------------------------------------------------------------------------

    def plan(self, day: int, slots: int) -> list[dict]:
        """The day's upgrades, following §14's policy as stage 3 changes it."""
        candidates = self._ranked(day)
        while True:
            if self._walk(candidates, slots, bundle=False):
                continue
            if self._walk(candidates, slots, bundle=True):
                continue
            break
        return [{"deployment_id": deployment_id, "ecosystem": key[0], "package": key[1],
                 "version": self.chosen[deployment_id][key]}
                for deployment_id, key in self.order]

    def _ranked(self, day: int) -> list[tuple]:
        """Every open exposure a plan may act on, by weight, then deployment, then advisory."""
        state = self.state
        candidates = []
        for deployment_id, held in state.exposures.items():
            deployment = state.deployments[deployment_id]
            if day % 7 not in deployment["windows"]:
                continue
            if state.frozen_on(deployment_id, day):
                continue
            for advisory_id, episode in held.items():
                advisory = state.advisories[advisory_id]
                weight = domain.weight(deployment["criticality"], advisory["severity"],
                                       advisory["exploited_day"], day, episode["fix_by"])
                candidates.append((-weight, deployment_id, advisory_id))
        candidates.sort()
        return candidates

    def _walk(self, candidates, slots: int, *, bundle: bool) -> bool:
        """One pass over the ranked list. Returns whether it added anything."""
        state = self.state
        for _, deployment_id, advisory_id in candidates:
            episode = state.exposures[deployment_id][advisory_id]
            key = (episode["ecosystem"], episode["package"])
            if key in self.chosen.get(deployment_id, {}):
                continue
            found = (self.bundle(deployment_id, advisory_id, key, slots) if bundle
                     else self.add_one(deployment_id, advisory_id, key, slots))
            if not found:
                continue
            self._commit(deployment_id, found)
            return True
        return False
