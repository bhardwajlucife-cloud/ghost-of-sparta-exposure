"""What a release requires of other packages, and the top-level packages that reach one.

A requirement is stored against the release that lists it, keyed by the version's
order tuple, so a version written another way finds the same requirements. `via`
follows requirements between the packages a deployment actually runs.
"""
from __future__ import annotations

from . import versions


class Requirements:
    """Every release's requirements, and `via` for a deployment's running packages."""

    def __init__(self):
        # (ecosystem, package, order) -> [{"package": name, "range": {...}}]
        self.by_release: dict[tuple, list[dict]] = {}
        self._resolved: dict[tuple, tuple] = {}
        self._via: dict[int, tuple] = {}

    def clone(self) -> "Requirements":
        """A copy that shares nothing mutable with this one."""
        fresh = Requirements()
        fresh.by_release = {key: [{"package": one["package"],
                                   "range": dict(one["range"])} for one in spans]
                            for key, spans in self.by_release.items()}
        return fresh

    # ---- requirements ----------------------------------------------------------------

    def add(self, key: tuple, version: str, requires) -> None:
        """Record what the release of `version` requires."""
        cache_key = (key[0], key[1], versions.order(key[0], version))
        self.by_release[cache_key] = [{"package": one["package"],
                                       "range": dict(one["range"])} for one in requires]
        self._resolved.pop(cache_key, None)
        self._via.clear()

    def get(self, key: tuple, version: str) -> list[dict]:
        """What the release of `version` requires, as published."""
        cache_key = (key[0], key[1], versions.order(key[0], version))
        return [{"package": one["package"], "range": dict(one["range"])}
                for one in self.by_release.get(cache_key, ())]

    def of(self, key: tuple, version: str) -> tuple:
        """The requirements of the release of `version`, as ((dep_key, low, high), ...)."""
        cache_key = (key[0], key[1], versions.order(key[0], version))
        found = self._resolved.get(cache_key)
        if found is None:
            found = tuple(
                ((key[0], one["package"]),
                 None if one["range"]["introduced"] is None
                 else versions.order(key[0], one["range"]["introduced"]),
                 None if one["range"]["fixed"] is None
                 else versions.order(key[0], one["range"]["fixed"]))
                for one in self.by_release.get(cache_key, ()))
            self._resolved[cache_key] = found
        return found

    @staticmethod
    def holds(key: tuple, version: str, low, high) -> bool:
        """Whether `version` of `key` lies inside the range `low`..`high`."""
        at = versions.order(key[0], version)
        return (low is None or at >= low) and (high is None or at < high)

    # ---- top-level packages ----------------------------------------------------------

    def via(self, packages: dict) -> dict:
        """For each package key of `packages`, the top-level package names that reach it.

        A package is top-level when no other package the deployment runs requires it,
        whatever the requirement's range says. A package no top-level package reaches
        has an empty list.
        """
        cached = self._via.get(id(packages))
        if cached is not None and cached[0] is packages:
            return cached[1]
        edges = {key: [dep for dep, _, _ in self.of(key, version) if dep in packages]
                 for key, version in packages.items()}
        required = {dep for deps in edges.values() for dep in deps}
        found: dict[tuple, set] = {key: set() for key in packages}
        for top in sorted(key for key in packages if key not in required):
            seen: set[tuple] = set()
            stack = [top]
            while stack:
                key = stack.pop()
                if key in seen:
                    continue
                seen.add(key)
                found[key].add(top[1])
                stack.extend(edges[key])
        result = {key: sorted(names) for key, names in found.items()}
        self._via[id(packages)] = (packages, result)
        return result
