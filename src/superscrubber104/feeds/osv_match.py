"""Matching delivered packages against a local copy of OSV, offline.

The copy is the per-ecosystem exports osv.dev publishes (``<Ecosystem>/all.zip``, one JSON record
per advisory), or JSON records in a directory. Every record is read; a member that cannot be
read makes the whole copy unusable (a partial copy silently misses advisories).

A package is matched by its OSV ecosystem and name, and its version is placed with that
ecosystem's ordering (``versions.py``) against each affected entry's explicit ``versions`` and its
``ECOSYSTEM``/``SEMVER`` ranges, as the OSV schema defines them. An entry the version cannot be
placed against (unorderable versions, or only ``GIT`` ranges) is "cannot tell", never "not
affected". Withdrawn advisories are not matches.
"""

import hashlib
import json
import math
import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.feeds.specifiers import Allowed, Bound, overlaps
from superscrubber104.feeds.versions import Unorderable, compare, sort_key

MEMBER_LIMIT = 64 << 20  # one advisory record
FILE_LIMIT = 4 << 30  # one export file on disk
_MAL = re.compile(r"^MAL-\d{4}-\d+$")

# OSV ecosystem (before any ":release") -> version ordering
ECOSYSTEM_KINDS = {
    "pypi": "pep440",
    "npm": "semver",
    "crates.io": "semver",
    "go": "semver",
    "hex": "semver",
    "pub": "semver",
    "nuget": "semver",
    "packagist": "semver",
    "swifturl": "semver",
    "conancenter": "semver",
    "maven": "maven",
    "rubygems": "rubygems",
    "almalinux": "rpm",
    "rocky linux": "rpm",
    "debian": "dpkg",
    "ubuntu": "dpkg",
}


class CopyError(Exception):
    """The local OSV copy cannot be used."""


@dataclass(frozen=True, slots=True)
class Entry:
    """One advisory's statement about one package."""

    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str  # critical, high, medium, low, or unknown
    cvss: str | None  # the vector the severity came from, if any
    score: str | None  # its base score, "9.8"
    url: str | None
    ecosystem: str
    versions: tuple[str, ...]
    ranges: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]  # (type, ((event, version), ...))


@dataclass(slots=True)
class Copy:
    """The local OSV copy, indexed by (ecosystem, name)."""

    entries: dict[tuple[str, str], list[Entry]] = field(default_factory=dict)
    ecosystems: set[str] = field(default_factory=set)  # lower-cased, as the records spell them
    # The ecosystems the copy holds in full: each export's folder (osv.dev's <Ecosystem>/all.zip
    # layout), or, for a file at the top, the ecosystems its records name. A record also lists
    # other ecosystems' packages; those alone never make an ecosystem covered.
    covered: set[str] = field(default_factory=set)
    records: int = 0
    withdrawn: int = 0
    built_at: datetime | None = None
    sha256: dict[str, str] = field(default_factory=dict)  # file (relative) -> digest read

    def lookup(self, ecosystem: str, name: str) -> list[Entry]:
        """Entries for a package in an ecosystem and every release of it (``Ubuntu:24.04`` also
        finds ``Ubuntu:24.04:LTS``)."""
        wanted = ecosystem.lower()
        found: list[Entry] = []
        for known in self.ecosystems:
            if known == wanted or known.startswith(wanted + ":"):
                found.extend(self.entries.get((known, normalise(known, name)), []))
        return found

    def has(self, ecosystem: str) -> bool:
        """Whether the copy holds this ecosystem's export (``Debian`` covers ``Debian:12``;
        ``Ubuntu:24.04:LTS`` covers ``Ubuntu:24.04``)."""
        wanted = ecosystem.lower()
        return any(
            c == wanted or wanted.startswith(c + ":") or c.startswith(wanted + ":")
            for c in self.covered
        )


def normalise(ecosystem: str, name: str) -> str:
    base = ecosystem.split(":", 1)[0].lower()
    if base == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if base in ("nuget", "packagist", "npm", "maven", "rubygems", "swifturl"):
        return name.lower()
    return name


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# --- severity -----------------------------------------------------------------------------------

_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def _roundup(value: float) -> float:
    whole = round(value * 100000)
    return whole / 100000.0 if whole % 10000 == 0 else (math.floor(whole / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """The CVSS v3.x base score of a vector, or None when it is not a complete v3 vector."""
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = metrics["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}
        weights = {k: _CVSS3_WEIGHTS[k][metrics[k]] for k in _CVSS3_WEIGHTS}
        privileges = pr[metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    return _roundup(min(1.08 * total if scope_changed else total, 10.0))


def _band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "none"


def _word(value: object) -> str | None:
    text = str(value or "").strip().lower()
    return (
        {"moderate": "medium", "important": "high"}.get(text, text)
        if text
        in (
            "critical",
            "high",
            "important",
            "moderate",
            "medium",
            "low",
        )
        else None
    )


def severity_of(
    record: dict[str, Any], affected: dict[str, Any]
) -> tuple[str, str | None, str | None]:
    """(severity, vector, score): the highest any source in the record gives. A malicious-package
    report (``MAL-``) is critical. With nothing to go on: ``unknown``."""
    best, vector, score = None, None, None
    candidates: list[tuple[str, str | None, str | None]] = []
    for source in (
        record.get("database_specific"),
        affected.get("database_specific"),
        affected.get("ecosystem_specific"),
    ):
        if isinstance(source, dict) and (word := _word(source.get("severity"))):
            candidates.append((word, None, None))
    for item in [*(record.get("severity") or []), *(affected.get("severity") or [])]:
        if isinstance(item, dict) and isinstance(item.get("score"), str):
            computed = cvss3_score(item["score"])
            if computed is not None:
                candidates.append((_band(computed), item["score"], f"{computed:.1f}"))
    if _MAL.match(str(record.get("id", ""))):
        candidates.append(("critical", None, None))
    for word, v, s in candidates:
        if best is None or _RANK[word] > _RANK[best]:
            best, vector, score = word, v, s
    return best or "unknown", vector, score


# --- reading the copy ---------------------------------------------------------------------------


def _records(path: Path, relative: str, copy: Copy) -> Iterator[dict[str, Any]]:
    if path.stat().st_size > FILE_LIMIT:
        raise CopyError(f"{relative} is larger than superscrubber104 will read")
    digest = hashlib.sha256()
    with path.open("rb") as raw:
        for block in iter(lambda: raw.read(1 << 20), b""):
            digest.update(block)
    copy.sha256[relative] = digest.hexdigest()
    try:
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    if not info.filename.endswith(".json"):
                        raise CopyError(f"{relative} holds {info.filename!r}, not an OSV record")
                    if info.file_size > MEMBER_LIMIT:
                        raise CopyError(f"{relative}: {info.filename} is too large to read")
                    yield _parse(archive.read(info), f"{relative}:{info.filename}")
        else:
            yield _parse(path.read_bytes(), relative)
    except (*ARCHIVE_ERRORS, OSError, RuntimeError, NotImplementedError, ValueError) as exc:
        raise CopyError(f"{relative} cannot be read: {exc}") from exc


def _parse(data: bytes, where: str) -> dict[str, Any]:
    try:
        record = json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CopyError(f"{where} is not valid JSON: {exc}") from exc
    if not isinstance(record, dict) or not isinstance(record.get("id"), str):
        raise CopyError(f"{where} is not an OSV record")
    return record


def files_of(directory: Path) -> list[str]:
    """The export files of a copy: every file under it (relative POSIX paths)."""
    return sorted(p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file())


def read_copy(directory: Path) -> Copy:
    """Read and index every record under ``directory``. Raises CopyError."""
    if not directory.is_dir():
        raise CopyError(f"OSV copy not found at {directory}")
    copy = Copy()
    files = files_of(directory)
    if not files:
        raise CopyError(f"no OSV exports under {directory}")
    for relative in files:
        if not relative.lower().endswith((".zip", ".json")):
            raise CopyError(f"{relative} is not an OSV export (.zip or .json)")
        folder = relative.split("/")[0].lower() if "/" in relative else None
        if folder:
            copy.covered.add(folder)
        for record in _records(directory / relative, relative, copy):
            try:
                _index(record, copy)
                if folder is None:  # a file at the top covers what its records name
                    for affected in record.get("affected") or []:
                        package = affected.get("package") if isinstance(affected, dict) else None
                        if isinstance(package, dict) and package.get("ecosystem"):
                            copy.covered.add(str(package["ecosystem"]).lower())
            except (TypeError, AttributeError, ValueError) as exc:
                raise CopyError(f"{relative}: {record['id']!r} is malformed: {exc}") from exc
    return copy


def _index(record: dict[str, Any], copy: Copy) -> None:
    copy.records += 1
    modified = _time(record.get("modified"))
    if modified and (copy.built_at is None or modified > copy.built_at):
        copy.built_at = modified
    if record.get("withdrawn"):
        copy.withdrawn += 1
        return
    aliases = tuple(str(a) for a in record.get("aliases") or [] if isinstance(a, str))
    url = next(
        (
            r.get("url")
            for r in record.get("references") or []
            if isinstance(r, dict) and r.get("type") == "ADVISORY"
        ),
        None,
    )
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict) or not isinstance(affected.get("package"), dict):
            continue
        ecosystem = str(affected["package"].get("ecosystem") or "")
        name = str(affected["package"].get("name") or "")
        if not ecosystem or not name:
            continue
        severity, vector, score = severity_of(record, affected)
        ranges = tuple(
            (
                str(r.get("type") or ""),
                tuple(
                    (key, str(value))
                    for event in r.get("events") or []
                    if isinstance(event, dict)
                    for key, value in event.items()
                    if key in ("introduced", "fixed", "last_affected", "limit")
                ),
            )
            for r in affected.get("ranges") or []
            if isinstance(r, dict)
        )
        entry = Entry(
            id=str(record["id"]),
            aliases=aliases,
            summary=str(record.get("summary") or record.get("details") or "")[:300],
            severity=severity,
            cvss=vector,
            score=score,
            url=str(url) if url else None,
            ecosystem=ecosystem,
            versions=tuple(str(v) for v in affected.get("versions") or []),
            ranges=ranges,
        )
        key = ecosystem.lower()
        copy.ecosystems.add(key)
        copy.entries.setdefault((key, normalise(ecosystem, name)), []).append(entry)


# --- matching -----------------------------------------------------------------------------------


def kind_of(ecosystem: str) -> str | None:
    return ECOSYSTEM_KINDS.get(ecosystem.split(":", 1)[0].lower())


def affects(entry: Entry, version: str) -> tuple[bool | None, list[str]]:
    """Whether the entry covers ``version`` (None: cannot tell), and the fixed versions it names."""
    kind = kind_of(entry.ecosystem)
    fixed = sorted({v for _, events in entry.ranges for k, v in events if k == "fixed"})
    if kind is None:
        return None, fixed
    # Listed versions match by equality only: one that cannot be ordered is not this version
    # unless it is the same text, but it leaves the list unable to say "not affected" on its own.
    listed_unknown = False
    for listed in entry.versions:
        try:
            if listed == version or compare(kind, listed, version) == 0:
                return True, fixed
        except Unorderable:
            listed_unknown = True
    placed = range_unknown = False
    for range_type, events in entry.ranges:
        if range_type not in ("ECOSYSTEM", "SEMVER"):
            continue
        range_kind = "semver" if range_type == "SEMVER" else kind
        try:
            if _in_range(range_kind, events, version):
                return True, fixed
            placed = True
        except Unorderable:
            range_unknown = True
    if range_unknown:
        return None, fixed  # a range this version cannot be placed against
    if placed:
        return False, fixed  # every range placed it outside
    if entry.versions and not listed_unknown:
        return False, fixed  # a complete list that does not name it
    return None, fixed  # only GIT ranges, or nothing this version can be placed against


def range_affects(entry: Entry, allowed: Allowed) -> tuple[bool | None, list[str], bool]:
    """Whether the entry covers any version in ``allowed`` (None: cannot tell), the fixed
    versions it names, and whether one of them is itself allowed (a newer allowed version
    avoids the advisory). PyPI only: specifiers are PEP 440."""
    fixed = sorted({v for _, events in entry.ranges for k, v in events if k == "fixed"})
    if kind_of(entry.ecosystem) != "pep440":
        return None, fixed, False
    unknown = False
    hit = False
    for listed in entry.versions:
        try:
            hit = hit or allowed.contains(listed)
        except Unorderable:
            unknown = True
    for range_type, events in entry.ranges:
        if range_type != "ECOSYSTEM":
            continue
        try:
            for low, high in _intervals(events):
                if overlaps(low, high, allowed.low, allowed.high) and not _only_excluded(
                    low, high, allowed
                ):
                    hit = True
        except Unorderable:
            unknown = True
    try:
        fixed_allowed = any(allowed.contains(v) for v in fixed)
    except Unorderable:
        fixed_allowed = False
    if hit:
        return True, fixed, fixed_allowed
    if unknown or (not any(t == "ECOSYSTEM" for t, _ in entry.ranges) and not entry.versions):
        return None, fixed, fixed_allowed
    return False, fixed, fixed_allowed


def _intervals(events: tuple[tuple[str, str], ...]) -> list[tuple[Bound, Bound]]:
    """The affected intervals a range's events describe, by the schema's rule."""
    zero = [e for e in events if e == ("introduced", "0")]
    rest = [e for e in events if e[0] != "limit" and e != ("introduced", "0")]
    ordered = zero + sorted(rest, key=lambda e: sort_key("pep440")(e[1]))
    found: list[tuple[Bound, Bound]] = []
    open_ = False  # whether the versions at this point are affected
    start: Bound = None
    for kind, value in ordered:
        if kind == "introduced" and not open_:
            open_, start = True, None if value == "0" else (value, True)
        elif kind in ("fixed", "last_affected") and open_:
            found.append((start, (value, kind == "last_affected")))
            open_ = False
    if open_:
        found.append((start, None))
    return found


def _only_excluded(low: Bound, high: Bound, allowed: Allowed) -> bool:
    """An interval of one version that ``!=`` takes out."""
    if low is None or high is None or not (low[1] and high[1]):
        return False
    if compare("pep440", low[0], high[0]) != 0:
        return False
    return any(compare("pep440", low[0], x) == 0 for x in allowed.excluded)


def _in_range(kind: str, events: tuple[tuple[str, str], ...], version: str) -> bool:
    """The OSV schema's evaluation: events in version order, the last that applies wins."""
    zero = [e for e in events if e == ("introduced", "0")]
    rest = [e for e in events if e[0] != "limit" and e != ("introduced", "0")]
    key = sort_key(kind)
    ordered = zero + sorted(rest, key=lambda e: key(e[1]))
    affected = False
    for key, value in ordered:
        if key == "introduced":
            if value == "0" or compare(kind, version, value) >= 0:
                affected = True
        elif key == "fixed":
            if compare(kind, version, value) >= 0:
                affected = False
        elif key == "last_affected" and compare(kind, version, value) > 0:
            affected = False
    return affected


# --- packages: from a purl to OSV ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Package:
    ecosystem: str | None  # None: the purl's ecosystem has no OSV data this tool can name
    name: str
    version: str | None
    why_not: str | None = None  # why the ecosystem could not be named


# Package types OSV publishes advisories for. Others (oci, huggingface, terraform, ...) have no
# OSV ecosystem; images are Trivy's.
_PURL_ECOSYSTEMS = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "golang": "Go",
    "nuget": "NuGet",
    "maven": "Maven",
    "gem": "RubyGems",
    "composer": "Packagist",
    "hex": "Hex",
    "pub": "Pub",
    "swift": "SwiftURL",
    "conan": "ConanCenter",
}
_OS_TYPES = ("rpm", "deb", "apk")


def in_scope(purl: str | None) -> bool:
    if not purl or not purl.startswith("pkg:"):
        return False
    kind = purl[4:].split("/", 1)[0].lower()
    return kind in _PURL_ECOSYSTEMS or kind in _OS_TYPES


def package_of(purl: str) -> Package:
    """The OSV ecosystem, name and version a purl names."""
    body = purl[4:].split("#", 1)[0]
    body, _, query = body.partition("?")
    qualifiers = dict(
        (unquote(k), unquote(v)) for k, _, v in (q.partition("=") for q in query.split("&") if q)
    )
    path, at, version_text = body.rpartition("@") if "@" in body else (body, "", "")
    version = unquote(version_text) if at else None
    kind, _, rest = path.partition("/")
    kind = kind.lower()
    parts = [unquote(p) for p in rest.split("/") if p]
    name = "/".join(parts)
    if kind in _PURL_ECOSYSTEMS:
        ecosystem = _PURL_ECOSYSTEMS[kind]
        if kind == "maven" and len(parts) >= 2:
            name = f"{'/'.join(parts[:-1]).replace('/', '.')}:{parts[-1]}"
        elif kind == "swift":
            name = f"https://{name}"
        return Package(ecosystem, name, version or None)
    if kind == "rpm":
        epoch = qualifiers.get("epoch")
        evr = f"{epoch}:{version}" if epoch and version else version
        release = re.search(r"\.el(\d+)", version or "")
        vendor = parts[0].lower() if len(parts) > 1 else ""
        names = {"almalinux": "AlmaLinux", "rocky": "Rocky Linux", "rockylinux": "Rocky Linux"}
        if vendor in names and release:
            return Package(f"{names[vendor]}:{release.group(1)}", parts[-1], evr)
        return Package(
            None,
            parts[-1] if parts else name,
            evr,
            "the distribution release this rpm is for is not known from the package (vendor "
            f"{vendor or 'unnamed'}, no .elN release tag for AlmaLinux or Rocky Linux)",
        )
    if kind == "deb":
        vendor = parts[0].lower() if len(parts) > 1 else ""
        debian = re.search(r"\+deb(\d+)u", version or "")
        ubuntu = re.search(r"~(\d\d\.\d\d)", version or "")
        if vendor == "debian" and debian:
            return Package(f"Debian:{debian.group(1)}", parts[-1], version)
        if vendor == "ubuntu" and ubuntu:
            return Package(f"Ubuntu:{ubuntu.group(1)}", parts[-1], version)
        return Package(
            None,
            parts[-1] if parts else name,
            version,
            "the distribution release this deb is for is not known from its version",
        )
    return Package(
        None,
        parts[-1] if parts else name,
        version,
        "the Alpine release this apk is for is not known from the package",
    )
