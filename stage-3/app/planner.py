"""The day's plan: rule 3's atomic requirements and rule 4's set-maximality.

A deployment's upgrades are carried out together, so a candidate upgrade is allowed
only when every requirement of, and on, each upgraded package holds afterwards.
Rule 4 asks for a *set* of upgrades of one deployment, so a single-package greedy
walk is not enough: when single additions stall, a search looks for the smallest
bundle that closes an exposure.

**Completeness.** The search has no fixed upgrade cutoff. Its depth bound is the
number of packages the deployment runs, because a package may be upgraded at most
once, so no legal bundle can be deeper. Every prune is exact:

* the depth bound -- a legal bundle cannot exceed the package count;
* the slot bound -- slots only grow as a bundle grows, so a bundle already over
  budget cannot come back under it;
* the transposition table -- a state is skipped only when it was already proven to
  fail with at least as much depth left.

So the search cannot discard a legal closing set. It runs as iterative deepening,
which makes the first bundle it returns a smallest one, as the policy asks.

**Budget.** `NODE_BUDGET` bounds the *minimality* search, never its legality: when
it runs out the planner falls back to `_any`, a plain depth-first search that
returns the first legal closing set it finds -- the reference policy's own search.
A plan therefore always closes what it can close; the budget can only cost the
"fewest upgrades" preference, never rule 4.

Slots are counted across the whole plan, as stage 2 counts them: the upgrades of one
`wren`, `heron` or `crane` package to the same version share a slot on however many
deployments, and each `plain` upgrade takes one of its own.
"""
from __future__ import annotations

import bisect

from . import domain
from .requires import Requirements

PLAIN = "plain"

# Nodes the *minimality* search may visit before it settles for a legal set. This is
# not a correctness bound: `_any` still finds a closing set when it is exhausted.
NODE_BUDGET = 200_000


class Planner:
    """The starting policy of §14 as stage 3 changes it."""

    def __init__(self, state):
        self.state = state
        self.chosen: dict[str, dict] = {}     # deployment -> {key: version}
        self.order: list[tuple[str, tuple]] = []
        self.groups: set[tuple] = set()       # (ecosystem, package, order) already taken
        self.plain = 0                        # `plain` upgrades already taken
        self.used = 0
        self._cand: dict[tuple, list[str]] = {}
        self._failed: set = set()

    # ---- slots (stage 2, "Plans") --------------------------------------------------------

    def _group(self, key: tuple, version: str) -> tuple:
        return (key[0], key[1], self.state.at(key, version))

    def _incremental(self, local: dict) -> int:
        """The slots `local` would add to the plan as it stands."""
        if len(local) == 1:
            (ecosystem, package), version = next(iter(local.items()))
            if ecosystem == PLAIN:
                return 1
            group = (ecosystem, package, self.state.at((ecosystem, package), version))
            return 0 if group in self.groups else 1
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

    def _problems(self, running: dict, mine: dict, assignments: dict) -> list[tuple]:
        """Every requirement on or of a moved package that does not hold."""
        state = self.state
        moved = set(assignments)
        current = dict(running)
        current.update(mine)
        current.update(assignments)
        found = []
        for key in moved:
            version = current[key]
            for required, low, high in state.requires.of(key, version):
                there = current.get(required)
                if there is None or not Requirements.holds(required, there, low, high):
                    found.append((key, required, low, high))
        for key, version in current.items():
            if key in moved:
                continue
            for required, low, high in state.requires.of(key, version):
                if required not in moved:
                    continue
                there = current.get(required)
                if there is None or not Requirements.holds(required, there, low, high):
                    found.append((key, required, low, high))
        return found

    # ---- candidate versions --------------------------------------------------------------

    def _candidates(self, key: tuple, running: dict, mine: dict) -> list[str]:
        """Released, unyanked versions of `key` newer than the one the deployment runs."""
        if key not in running or key in mine:
            return []
        cache_key = (key, running[key])
        cached = self._cand.get(cache_key)
        if cached is not None:
            return cached
        at = self.state.at(key, running[key])
        found = [text for text in self.state.releases.get(key, ())
                 if not self.state.yanked(key, text) and self.state.at(key, text) > at]
        found.sort(key=lambda text: self.state.at(key, text))
        self._cand[cache_key] = found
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
        if not any(self._candidates(other, running, mine) for other in running):
            return None
        bound = len(running) - len(mine)
        if bound < 1:
            return None
        signature = (deployment_id, key, frozenset(mine.items()), self.used,
                     frozenset(self.groups))
        if signature in self._failed:
            return None
        budget = [NODE_BUDGET]
        memo: dict[frozenset, int] = {}
        for depth in range(1, bound + 1):
            for version in targets:
                trial = {key: version}
                if self.used + self._incremental(trial) > slots:
                    continue
                found = self._solve(running, mine, trial, depth - 1, memo, budget, slots)
                if found is not None:
                    return found
            if budget[0] <= 0:
                break
        # The minimality search ran out of nodes: settle for a legal closing set, which
        # is what rule 4 asks for. Only the "fewest upgrades" preference is lost.
        found = self._any(running, mine, key, targets, slots)
        if found is None:
            self._failed.add(signature)
        return found

    def _solve(self, running: dict, mine: dict, assignments: dict, depth_left: int,
               memo: dict, budget: list, slots: int) -> dict | None:
        """The smallest set of further upgrades that mends every broken requirement."""
        signature = frozenset(assignments.items())
        if memo.get(signature, -1) >= depth_left:
            return None
        budget[0] -= 1
        if budget[0] <= 0:
            return None
        problems = self._problems(running, mine, assignments)
        if not problems:
            return dict(assignments)
        if depth_left <= 0:
            memo[signature] = max(memo.get(signature, -1), depth_left)
            return None
        for package, version in self._fixes(running, mine, assignments, problems[0]):
            trial = {**assignments, package: version}
            if self.used + self._incremental(trial) > slots:
                continue
            found = self._solve(running, mine, trial, depth_left - 1, memo, budget, slots)
            if found is not None:
                return found
        memo[signature] = max(memo.get(signature, -1), depth_left)
        return None

    def _any(self, running: dict, mine: dict, key: tuple, targets: list[str],
             slots: int) -> dict | None:
        """A legal closing set, found depth-first: the reference policy's own search.

        This is the fallback when the minimality search exhausts its node budget. It
        returns the first set that closes the exposure and satisfies rule 3, so rule 4
        still holds; only the "fewest upgrades" preference is given up.
        """
        seen: set = set()

        def walk(assignments: dict) -> dict | None:
            signature = frozenset(assignments.items())
            if signature in seen:
                return None
            seen.add(signature)
            if self.used + self._incremental(assignments) > slots:
                return None
            problems = self._problems(running, mine, assignments)
            if not problems:
                return dict(assignments)
            for package, version in self._fixes(running, mine, assignments, problems[0]):
                found = walk({**assignments, package: version})
                if found is not None:
                    return found
            return None

        for version in targets:
            trial = {key: version}
            if self.used + self._incremental(trial) > slots:
                continue
            found = walk(trial)
            if found is not None:
                return found
        return None

    def _fixes(self, running: dict, mine: dict, assignments: dict,
               problem: tuple) -> list[tuple]:
        """Ways to mend one broken requirement, the ones that mend it alone first.

        Either the required package moves into the range, or the package that requires
        it moves to a newer release. Both are one upgrade; the second may leave the
        requirement broken, which the search then mends in turn.
        """
        holder, required, low, high = problem
        direct: list[tuple] = []
        later: list[tuple] = []
        if required not in assignments:
            for version in self._candidates(required, running, mine):
                if Requirements.holds(required, version, low, high):
                    direct.append((required, version))
        if holder not in assignments:
            for version in self._candidates(holder, running, mine):
                later.append((holder, version))
        return direct + later

    # ---- the walk ------------------------------------------------------------------------

    def plan(self, day: int, slots: int) -> list[dict]:
        """The day's upgrades: one ordered sweep, then a maximality sweep.

        The sweep adds every legal single upgrade as it meets it, so the ranked list is
        walked once instead of being restarted after each addition. That restart was what
        made planning quadratic in the number of open exposures: with 27,000 exposures and
        thousands of additions it re-scanned the whole list thousands of times.

        Rule 4 is then enforced by `_maximise`, which runs only while slots remain. The
        §14 starting policy is explicitly not a requirement, so a deterministic policy that
        produces legal maximal plans is used; no legal closing set is given up for speed.
        """
        candidates = self._ranked(day)
        for _, deployment_id, advisory_id in candidates:
            found = self._single(deployment_id, advisory_id, slots)
            if found is not None:
                self._commit(deployment_id, found)
        self._maximise(candidates, slots)
        return [{"deployment_id": deployment_id, "ecosystem": key[0], "package": key[1],
                 "version": self.chosen[deployment_id][key]}
                for deployment_id, key in self.order]

    def _single(self, deployment_id: str, advisory_id: str, slots: int):
        """The one upgrade this exposure would take, or None when it takes none."""
        episode = self.state.exposures[deployment_id][advisory_id]
        key = (episode["ecosystem"], episode["package"])
        if key in self.chosen.get(deployment_id, {}):
            return None
        return self.add_one(deployment_id, advisory_id, key, slots)

    def _maximise(self, candidates, slots: int) -> None:
        """Rule 4: while slots remain, no deployment may keep a legal closing set.

        A candidate that failed can only have become legal because a shared slot group was
        paid for by another deployment, or because an upgrade of its own deployment changed
        its requirements. Re-examining the list covers both, and a sweep that adds nothing
        ends the search. Single upgrades are swept first and bundles only once no single
        upgrade anywhere can be added, so a bundle search is not paid for on every pass.
        """
        while True:
            if self._sweep(candidates, slots, bundle=False):
                continue
            if self._sweep(candidates, slots, bundle=True):
                continue
            return

    def _may_bundle(self, key: tuple, slots: int) -> bool:
        """Whether a bundle for `key` could fit at all.

        A bundle needs at least one upgrade, and every upgrade of a non-`plain` package
        costs a slot unless its group is already paid for. So once the budget is full, only
        a bundle whose target group is already paid can fit -- and that is a cheap test,
        where running the search would not be.
        """
        if self.used < slots:
            return True
        if key[0] == PLAIN:
            return False
        return any((key[0], key[1], self.state.at(key, text)) in self.groups
                   for text in self.state.releases.get(key, ()))

    def _sweep(self, candidates, slots: int, *, bundle: bool) -> bool:
        """One pass over the ranked list, adding every legal upgrade it meets."""
        added = False
        for _, deployment_id, advisory_id in candidates:
            episode = self.state.exposures[deployment_id][advisory_id]
            key = (episode["ecosystem"], episode["package"])
            if key in self.chosen.get(deployment_id, {}):
                continue
            found = self.add_one(deployment_id, advisory_id, key, slots)
            if found is None and bundle and self._may_bundle(key, slots):
                found = self.bundle(deployment_id, advisory_id, key, slots)
            if found is not None:
                self._commit(deployment_id, found)
                added = True
        return added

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
