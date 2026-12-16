"""Version ordering for each package ecosystem, as OSV ranges need it.

``compare(kind, a, b)`` returns -1, 0 or 1. A version an ecosystem's rules cannot order raises
``Unorderable``: the caller records that advisory as not assessed, never as unaffected.

Kinds: ``pep440`` (PyPI), ``semver`` (npm, crates.io, Go, Hex, Pub, NuGet, Packagist, SwiftURL,
ConanCenter; leniently: a leading ``v``, two or four numeric parts, a pre-release without a dash),
``maven``, ``rubygems``, ``rpm`` and ``dpkg``.

PEP 440 orders by epoch and release before anything else, so a version with a malformed tail
(``2.6.0-cu124``, as some advisories write a build) is still ordered against one whose epoch or
release differs; against the same release it is ``Unorderable``.
"""

import re
from functools import cmp_to_key
from typing import Any

from superscrubber104.formats.deb import deb_vercmp
from superscrubber104.formats.rpm import compare_evr


class Unorderable(ValueError):
    """A version this ecosystem's rules cannot place."""


# --- PEP 440 ------------------------------------------------------------------------------------

_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$",
    re.I,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _pep440_key(version: str) -> tuple[Any, ...]:
    m = _PEP440.match(version)
    if m is None:
        raise Unorderable(f"not a PEP 440 version: {version[:80]!r}")
    release = [int(p) for p in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    has_pre = m.group("pre_l") is not None
    has_post = m.group("post_n1") is not None or m.group("post_l") is not None
    has_dev = m.group("dev_l") is not None
    pre: tuple[int, int, int]
    if has_pre:
        pre = (1, _PRE_RANK[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
    elif has_dev and not has_post:
        pre = (0, 0, 0)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (2, 0, 0)
    post = (1, int(m.group("post_n1") or m.group("post_n2") or 0)) if has_post else (0, 0)
    dev = (0, int(m.group("dev_n") or 0)) if has_dev else (1, 0)
    local: tuple[tuple[int, int, str], ...] = ()
    if m.group("local"):
        local = tuple(
            (1, int(part), "") if part.isdigit() else (0, 0, part.lower())
            for part in re.split(r"[-_.]", m.group("local"))
        )
    return (int(m.group("epoch") or 0), tuple(release), pre, post, dev, local)


_PEP440_RELEASE = re.compile(r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)", re.I)


def _pep440_release(version: str) -> tuple[int, tuple[int, ...]] | None:
    """The epoch and release a version starts with (trailing zeros dropped), however it ends."""
    m = _PEP440_RELEASE.match(version)
    if m is None:
        return None
    release = [int(p) for p in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    return int(m.group("epoch") or 0), tuple(release)


# --- SemVer, leniently --------------------------------------------------------------------------

_SEMVER = re.compile(
    r"^\s*[vV]?(?P<nums>\d+(?:\.\d+){0,3})(?:[-.]?(?P<pre>[0-9A-Za-z][0-9A-Za-z.-]*))?"
    r"(?:\+[0-9A-Za-z.-]*)?\s*$"
)


def _semver_key(version: str) -> tuple[Any, ...]:
    m = _SEMVER.match(version)
    if m is None:
        raise Unorderable(f"not a semantic version: {version[:80]!r}")
    nums = [int(p) for p in m.group("nums").split(".")]
    nums += [0] * (4 - len(nums))
    pre = m.group("pre")
    if pre is None:
        return (tuple(nums), (1,))
    ids = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part.lower())
        for part in re.split(r"[.-]", pre)
        if part
    )
    return (tuple(nums), (0, ids))


# --- Maven and RubyGems: compared item by item, the shorter padded -----------------------------

_MAVEN_QUALIFIERS = {
    "alpha": 0,
    "a": 0,
    "beta": 1,
    "b": 1,
    "milestone": 2,
    "m": 2,
    "rc": 3,
    "cr": 3,
    "snapshot": 4,
    "": 5,
    "ga": 5,
    "final": 5,
    "release": 5,
    "sp": 6,
}
_MAVEN_RELEASE = (1, 5, "")


def _maven_items(version: str) -> list[tuple[int, int, str]]:
    text = version.strip().lower()
    if not text or len(text) > 256:
        raise Unorderable(f"not a Maven version: {version[:80]!r}")
    items: list[tuple[int, int, str]] = []
    for token in re.findall(r"\d+|[a-z]+", text):
        if token.isdigit():
            items.append((2, int(token), ""))
        else:
            # Trailing zeros end each part: 1.0-rc1 is 1-rc1, as Maven normalises it.
            while len(items) > 1 and items[-1] == (2, 0, ""):
                items.pop()
            known = _MAVEN_QUALIFIERS.get(token)
            # unknown qualifiers: after the known ones, by name
            items.append((1, known, "") if known is not None else (1, 7, token))
    while items and items[-1] in ((2, 0, ""), _MAVEN_RELEASE):
        items.pop()
    return items


def _rubygems_items(version: str) -> list[tuple[int, int, str]]:
    text = version.strip()
    if not re.fullmatch(r"[0-9]+(?:[.-]?[0-9a-zA-Z]+)*", text):
        raise Unorderable(f"not a RubyGems version: {version[:80]!r}")
    return [
        (1, int(t), "") if t.isdigit() else (0, 0, t) for t in re.findall(r"[0-9]+|[a-zA-Z]+", text)
    ]


def _padded(a: list[tuple[int, int, str]], b: list[tuple[int, int, str]], pad: Any) -> int:
    for index in range(max(len(a), len(b))):
        x = a[index] if index < len(a) else pad
        y = b[index] if index < len(b) else pad
        if x != y:
            return -1 if x < y else 1
    return 0


def _sign(a: Any, b: Any) -> int:
    return int(a > b) - int(a < b)


def compare(kind: str, a: str, b: str) -> int:
    """-1, 0 or 1; raises Unorderable for a version the kind's rules cannot place."""
    if kind == "pep440":
        try:
            return _sign(_pep440_key(a), _pep440_key(b))
        except Unorderable:
            ra, rb = _pep440_release(a), _pep440_release(b)
            if ra is None or rb is None or ra == rb:
                raise
            return _sign(ra, rb)
    if kind == "semver":
        return _sign(_semver_key(a), _semver_key(b))
    if kind == "maven":
        return _padded(_maven_items(a), _maven_items(b), _MAVEN_RELEASE)
    if kind == "rubygems":
        return _padded(_rubygems_items(a), _rubygems_items(b), (1, 0, ""))
    if kind in ("rpm", "dpkg"):
        for value in (a, b):
            if not value or len(value) > 256 or not re.fullmatch(r"[\w.+~:^-]+", value):
                raise Unorderable(f"not an {kind} version: {value[:80]!r}")
        result = compare_evr(a, b) if kind == "rpm" else deb_vercmp(a, b)
        return _sign(result, 0)
    raise Unorderable(f"no version ordering for {kind}")


def sort_key(kind: str) -> Any:
    """A key for ``sorted`` (raises Unorderable while sorting, like ``compare``)."""
    return cmp_to_key(lambda a, b: compare(kind, a, b))
