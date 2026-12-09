"""Assessments read once on the server and answered in parts.

A real delivery's assessment runs to hundreds of megabytes (410,000 findings): too much for a
page to hold. The interface reads it here, keeps the one most recently used, and gives the page
what it shows: the cards and tables, one page of findings under the page's filters, one finding,
or the findings a reviewer can decide. Every finding stays reachable; nothing is left out of the
counts. Read as data only: a JSON object of kind Assessment, nothing else.
"""

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PAGE_LIMIT = 2000  # findings in one answer; the page asks for the next
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_DISPOSITION = {"block": 0, "require-approval": 1, "warn": 2, "allow": 3}
_FILTERS = ("disposition", "result", "severity", "rule")


class EvidenceError(Exception):
    """An assessment that cannot be opened, with the HTTP status that says why."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def locate(path: Path) -> Path:
    """The assessment file: the path itself, or the single assessment*.json in a folder."""
    if path.is_dir():
        found = sorted(path.glob("assessment*.json"))
        if len(found) != 1:
            raise EvidenceError(400, "the folder holds no single assessment*.json; give the file")
        path = found[0]
    if path.suffix.lower() != ".json" or not path.is_file():
        raise EvidenceError(404, "no assessment file there")
    return path


def _where(subject: Any) -> str:
    if not isinstance(subject, dict):
        return ""
    artifact = subject.get("artifact")
    if isinstance(artifact, dict):
        text = str(artifact.get("path", "")) + "".join(
            f"!/{m}" for m in artifact.get("member") or ()
        )
    else:
        text = str(subject.get("unit") or subject.get("component") or subject.get("name") or "")
        text = text or str(subject.get("kind", ""))
    return f"{text}#{subject['locator']}" if subject.get("locator") else text


@dataclass
class Loaded:
    """One assessment: its head (everything but the findings), and its findings in order."""

    path: Path
    head: dict[str, Any]
    rows: list[tuple[dict[str, Any], dict[str, Any]]]  # (finding, decision), in display order
    by_id: dict[str, int]
    rules: list[str]
    _text: list[str] | None = field(default=None, repr=False)

    @classmethod
    def read(cls, path: Path) -> "Loaded":
        try:
            data = json.loads(path.read_bytes())
        except (ValueError, OSError) as exc:
            raise EvidenceError(400, f"not readable as JSON: {exc}") from exc
        if not isinstance(data, dict) or data.get("kind") != "Assessment":
            raise EvidenceError(400, "that file is not an assessment")
        findings = [f for f in data.get("findings") or [] if isinstance(f, dict)]
        decisions = {
            d.get("finding"): d for d in data.get("decisions") or [] if isinstance(d, dict)
        }
        rows = [(f, decisions.get(f.get("id")) or {}) for f in findings]
        rows.sort(
            key=lambda row: (
                _DISPOSITION.get(str(row[1].get("disposition")), 9),
                _SEVERITY.get(str(row[0].get("severity")), 9),
                str(row[0].get("rule")),
            )
        )
        head = {k: v for k, v in data.items() if k not in ("findings", "decisions")}
        return cls(
            path=path,
            head=head,
            rows=rows,
            by_id={str(f.get("id")): i for i, (f, _) in enumerate(rows)},
            rules=sorted({str(f.get("rule")) for f, _ in rows}),
        )

    def opened(self) -> dict[str, Any]:
        return {"path": str(self.path), "head": self.head, "rules": self.rules,
                "total": len(self.rows)}  # fmt: skip

    def _haystack(self) -> list[str]:
        if self._text is None:  # built on the first text search, then kept
            self._text = [
                " ".join(
                    (
                        str(f.get("rule", "")),
                        str(f.get("title", "")),
                        _where(f.get("subject")),
                        json.dumps(f.get("attributes") or {}, sort_keys=True),
                        str(f.get("notAssessedReason", "")),
                    )
                ).lower()
                for f, _ in self.rows
            ]
        return self._text

    def page(self, query: dict[str, Any]) -> dict[str, Any]:
        """The findings under the page's filters, from ``offset``, at most ``limit``."""
        wanted = {k: str(query[k]) for k in _FILTERS if query.get(k)}
        text = str(query.get("text") or "").strip().lower()
        haystack = self._haystack() if text else None
        offset = max(0, int(query.get("offset") or 0))
        limit = min(PAGE_LIMIT, max(1, int(query.get("limit") or 200)))
        matched = 0
        rows: list[dict[str, Any]] = []
        for index, (finding, decision) in enumerate(self.rows):
            if wanted.get("disposition") and decision.get("disposition") != wanted["disposition"]:
                continue
            if wanted.get("result") and finding.get("result") != wanted["result"]:
                continue
            if wanted.get("severity") and finding.get("severity") != wanted["severity"]:
                continue
            if wanted.get("rule") and finding.get("rule") != wanted["rule"]:
                continue
            if haystack is not None and text not in haystack[index]:
                continue
            if offset <= matched < offset + limit:
                rows.append({"finding": finding, "decision": decision})
            matched += 1
        return {"total": len(self.rows), "matched": matched, "offset": offset, "rows": rows}

    def one(self, finding_id: str) -> dict[str, Any]:
        index = self.by_id.get(finding_id)
        if index is None:
            raise EvidenceError(404, "no such finding in this assessment")
        finding, decision = self.rows[index]
        return {"finding": finding, "decision": decision}

    def to_decide(self) -> dict[str, Any]:
        """What a reviewer can decide (blockers and approvals that are not final), and how
        many final refusals no approval can change."""
        open_ = [
            {"finding": f, "decision": d}
            for f, d in self.rows
            if not d.get("final") and d.get("disposition") in ("block", "require-approval")
        ]
        final = sum(1 for _, d in self.rows if d.get("final") and d.get("disposition") == "block")
        return {"path": str(self.path), "summary": self.head.get("summary"), "open": open_,
                "final": final}  # fmt: skip


class Evidence:
    """Keeps the assessment most recently opened; reads it again only when the file changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._key: tuple[str, int, int] | None = None
        self._loaded: Loaded | None = None

    def load(self, where: Path) -> Loaded:
        path = locate(where)
        stat = path.stat()
        key = (str(path.resolve()), stat.st_mtime_ns, stat.st_size)
        with self._lock:  # one read at a time: a large one takes a while and much memory
            if self._key != key or self._loaded is None:
                self._loaded = None  # let the old one go before reading the new
                self._loaded = Loaded.read(path)
                self._key = key
            return self._loaded
