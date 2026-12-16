"""PEP 440 version specifiers (``>=2.0,<3``, ``~=1.4``, ``==2.*``) as a range of versions.

A requirement without an exact version allows a range; advisories are matched against the whole
range (``osv_match.range_affects``). The range is one interval, the intersection of every clause,
less the exact versions ``!=`` excludes. Two things make it wider than pip's, never narrower: a
``!=X.*`` clause is not taken out, and pre-releases are not left out (pip skips them unless asked).
"""

import re
from dataclasses import dataclass, field

from superscrubber104.feeds.versions import compare

Bound = tuple[str, bool] | None  # (version, inclusive); None: unbounded

_CLAUSE = re.compile(r"^\s*(?P<op>~=|===|==|!=|<=|>=|<|>)\s*(?P<version>[A-Za-z0-9][^\s,]*)\s*$")
_RELEASE = re.compile(r"^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)", re.I)


class SpecifierError(ValueError):
    """A specifier this module cannot read."""


@dataclass(frozen=True, slots=True)
class Allowed:
    """The versions a specifier allows."""

    low: Bound = None
    high: Bound = None
    excluded: tuple[str, ...] = field(default_factory=tuple)

    def contains(self, version: str) -> bool:
        """Raises ``Unorderable`` when the version cannot be placed."""
        if any(compare("pep440", version, x) == 0 for x in self.excluded):
            return False
        return overlaps(self.low, self.high, (version, True), (version, True))


def _next(prefix: str) -> str:
    """The first version after all that start with ``prefix`` (``2.4`` -> ``2.5.dev0``)."""
    m = _RELEASE.match(prefix)
    if m is None or m.end() != len(prefix):
        raise SpecifierError(f"not a release: {prefix[:80]!r}")
    parts = m.group("release").split(".")
    parts[-1] = str(int(parts[-1]) + 1)
    epoch = f"{m.group('epoch')}!" if m.group("epoch") else ""
    return f"{epoch}{'.'.join(parts)}.dev0"


def parse(specifier: str) -> Allowed:
    """The range a specifier allows; an empty specifier allows every version."""
    low: Bound = None
    high: Bound = None
    excluded: list[str] = []
    for text in specifier.split(","):
        if not text.strip():
            continue
        m = _CLAUSE.match(text)
        if m is None:
            raise SpecifierError(f"not a version specifier: {text.strip()[:80]!r}")
        op, version = m["op"], m["version"]
        lows: list[Bound] = []
        highs: list[Bound] = []
        if op in ("==", "!=") and version.endswith(".*"):
            if op == "!=":
                continue  # wider, never narrower
            prefix = version[:-2]
            lows.append((f"{prefix}.dev0", True))
            highs.append((_next(prefix), False))
        elif op == "~=":
            m2 = _RELEASE.match(version)
            if m2 is None or "." not in m2.group("release"):
                raise SpecifierError(f"~= needs two release parts: {version[:80]!r}")
            epoch = f"{m2.group('epoch')}!" if m2.group("epoch") else ""
            lows.append((version, True))
            highs.append((_next(epoch + m2.group("release").rsplit(".", 1)[0]), False))
        elif op in ("==", "==="):
            lows.append((version, True))
            highs.append((version, True))
        elif op == "!=":
            excluded.append(version)
        elif op == ">=":
            lows.append((version, True))
        elif op == ">":
            lows.append((version, False))
        elif op == "<=":
            highs.append((version, True))
        else:
            highs.append((version, False))
        for bound in lows:
            low = _tighter(low, bound, upper=False)
        for bound in highs:
            high = _tighter(high, bound, upper=True)
    return Allowed(low, high, tuple(excluded))


def _tighter(current: Bound, new: Bound, *, upper: bool) -> Bound:
    if current is None:
        return new
    if new is None:
        return current
    order = compare("pep440", new[0], current[0])
    if order == 0:
        return (current[0], current[1] and new[1])
    return new if (order < 0) == upper else current


def overlaps(low_a: Bound, high_a: Bound, low_b: Bound, high_b: Bound) -> bool:
    """Whether two intervals share a version (raises ``Unorderable``)."""
    low = _tighter(low_a, low_b, upper=False)
    high = _tighter(high_a, high_b, upper=True)
    if low is None or high is None:
        return True
    order = compare("pep440", low[0], high[0])
    return order < 0 or (order == 0 and low[1] and high[1])
