"""What an edited policy would change on evidence already gathered, without a new run.

``superscrubber104 policy what-if`` re-decides an assessment's findings under another policy: the
same findings, the approvals the assessment counted, a new decision for each. Nothing is checked
again and nothing is written: the result is a preview, never evidence. Settings that change what
is checked, trusted or reported (scanners, limits, licences, allowlists, keys, controls) only
show in a new run, and the result says which of those the policy sets.

Findings are decided one at a time from the parsed file, so a large assessment needs its JSON in
memory but not a second copy as objects.
"""

import json
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from typing import Any

from superscrubber104.catalog import builtin_registry
from superscrubber104.core.errors import ConfigError
from superscrubber104.core.model import (
    ApprovalRecord,
    Decision,
    Disposition,
    Finding,
    Result,
    Summary,
    summarize,
)
from superscrubber104.core.policy import Policy
from superscrubber104.core.policy_help import PREVIEWED
from superscrubber104.core.serde import from_data

# Approvals a verifier set aside only because the finding did not need one then: under another
# policy it might, and they were otherwise sound.
_ELIGIBLE_REASONS = {None, "this finding does not need approval"}
_SECTIONS = (
    "identity",
    "transfer",
    "trust",
    "licences",
    "allowlists",
    "limits",
    "plugins",
    "runtimes",
    "runtime",
    "freshness",
    "controls",
)


@dataclass(frozen=True, slots=True)
class Change:
    """Findings of one rule whose decision would change, and one of them as an example."""

    rule: str
    before: str
    after: str
    count: int
    example: str


@dataclass(frozen=True, slots=True)
class WhatIf:
    source: str
    stage: str
    today: date
    policy: str  # name and version of the edited policy
    before: Summary
    after: Summary
    changed: int
    changes: tuple[Change, ...]
    approvals_counted: int
    content_hashes: bool
    sections: tuple[str, ...]  # sections the policy sets that only a new run shows

    def to_json(self, limit: int = 500) -> dict[str, Any]:
        def summary(s: Summary) -> dict[str, Any]:
            return {
                "verdict": s.verdict.value,
                "dispositions": {d.value: s.dispositions.get(d, 0) for d in Disposition},
            }

        return {
            "source": self.source,
            "stage": self.stage,
            "today": self.today.isoformat(),
            "policy": self.policy,
            "before": summary(self.before),
            "after": summary(self.after),
            "changed": self.changed,
            "changes": [
                {
                    "rule": c.rule,
                    "from": c.before,
                    "to": c.after,
                    "count": c.count,
                    "example": c.example,
                }
                for c in self.changes[:limit]
            ],
            "moreChanges": max(0, len(self.changes) - limit),
            "approvalsCounted": self.approvals_counted,
            "contentHashes": self.content_hashes,
            "notPreviewed": list(self.sections),
            "previewed": sorted(PREVIEWED),
        }


def locate(path: Path) -> Path:
    """An assessment file, or the one assessment*.json in a folder (a bundle or evidence)."""
    if path.is_file():
        return path
    found = sorted(path.glob("assessment*.json")) if path.is_dir() else []
    if len(found) != 1:
        raise ConfigError(
            f"{path}: expected an assessment file, or a folder holding exactly one "
            f"assessment*.json (found {len(found)})"
        )
    return found[0]


def _content_hashes(assessment: Path) -> dict[str, str]:
    """Each delivered file's sha256 from the analysis beside the assessment, for waivers pinned to
    content (as pack and verify pass them: files, not archive members); empty if there is none."""
    name = assessment.name.replace("assessment", "analysis", 1)
    analysis = assessment.with_name(name)
    if not analysis.is_file():
        return {}
    try:
        data = json.loads(analysis.read_bytes())
    except (OSError, ValueError):
        return {}
    hashes: dict[str, str] = {}
    for artifact in data.get("artifacts", ()) if isinstance(data, dict) else ():
        try:
            ref, sha = artifact["ref"], artifact["hashes"]["sha256"]
        except (KeyError, TypeError):
            continue
        if not ref.get("member") and isinstance(ref.get("path"), str) and isinstance(sha, str):
            hashes[ref["path"]] = sha
    return hashes


def what_if(source: Path, policy: Policy, *, today: date) -> WhatIf:
    path = locate(source)
    try:
        data = json.loads(path.read_bytes())
        before = from_data(Summary, data["summary"])
        decided = {d["finding"]: d for d in data.get("decisions", ())}
        records = [from_data(ApprovalRecord, r) for r in data.get("approvals", ())]
        stage = str(data.get("stage", ""))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ConfigError(f"cannot read the assessment {path}: {exc}") from exc

    holders: dict[str, set[str]] = {}
    for record in records:
        if record.reason in _ELIGIBLE_REASONS and record.holder:
            holders.setdefault(record.finding, set()).add(record.holder)

    hashes = _content_hashes(path)
    registry = builtin_registry(policy.catalog())
    results: Counter[Result] = Counter()
    decisions: list[Decision] = []
    grouped: dict[tuple[str, str, str], list[Any]] = {}
    changed = 0
    for finding in _findings(data, path):
        results[finding.result] += 1
        final = registry.get(finding.rule).final if finding.rule in registry else False
        decision = policy.decide(
            finding,
            today=today,
            content_sha256=hashes.get(finding.subject.display),
            final=final,
        )
        decisions.append(decision)
        old = decided.get(finding.id, {})
        before_label = _label(
            str(old.get("disposition")), bool(old.get("final")), old.get("approvalsRequired")
        )
        after_label = _label(
            decision.disposition.value, decision.final, decision.approvals_required
        )
        if before_label != after_label:
            changed += 1
            key = (finding.rule, before_label, after_label)
            entry = grouped.setdefault(key, [0, finding.subject.display])
            entry[0] += 1
    del data

    by_id = {d.finding: d for d in decisions}
    approved = {
        finding
        for finding, who in holders.items()
        if (d := by_id.get(finding)) is not None
        and d.clearable
        and len(who) >= max(1, d.approvals_required)
    }
    after = replace(summarize((), decisions, approved), results=dict(results))
    changes = tuple(
        Change(rule, old, new, count, example)
        for (rule, old, new), (count, example) in sorted(
            grouped.items(), key=lambda item: (-item[1][0], item[0])
        )
    )
    sections = tuple(s for s in _SECTIONS if _sets(policy, s))
    return WhatIf(
        source=str(path),
        stage=stage,
        today=today,
        policy=f"{policy.name} {policy.version}",
        before=before,
        after=after,
        changed=changed,
        changes=changes,
        approvals_counted=sum(1 for r in records if r.counted),
        content_hashes=bool(hashes),
        sections=sections,
    )


def _label(disposition: str, final: bool, approvals: object) -> str:
    """A decision as the preview compares it: its disposition, and what it would take to clear
    it (nothing, if final; else so many approvals)."""
    if final:
        return f"{disposition} (final)"
    gated = disposition in (Disposition.BLOCK.value, Disposition.REQUIRE_APPROVAL.value)
    if gated and isinstance(approvals, int) and approvals:
        return f"{disposition} ({approvals} approval{'s' if approvals != 1 else ''})"
    return disposition


def _findings(data: Mapping[str, Any], path: Path) -> Iterator[Finding]:
    for index, item in enumerate(data.get("findings", ())):
        try:
            yield from_data(Finding, item, f"$.findings[{index}]")
        except (ValueError, TypeError) as exc:
            raise ConfigError(f"cannot read the assessment {path}: {exc}") from exc


def _sets(policy: Policy, section: str) -> bool:
    """Whether the policy sets anything in a section a preview cannot show."""
    default = Policy.default()
    fields = {
        "identity": ("identity",),
        "transfer": ("max_bundle_age", "clock_tolerance"),
        "trust": ("signers", "upstream", "minimum_trust"),
        "licences": ("licences",),
        "allowlists": ("allowlists",),
        "limits": ("limits",),
        "plugins": ("plugins",),
        "runtimes": ("runtimes",),
        "runtime": ("compatibility",),
        "freshness": ("feed_max_age", "mirror_max_age"),
        "controls": ("control_framework", "control_catalog", "control_overrides"),
    }[section]
    return any(getattr(policy, f) != getattr(default, f) for f in fields)


def render(result: WhatIf) -> str:
    """The preview as text, for the command line."""
    lines = [
        f"assessment: {result.source} ({result.stage})",
        f"policy:     {result.policy}, decided as of {result.today.isoformat()}",
        "",
        f"{'':18}{'before':>12}{'after':>12}",
    ]
    for d in Disposition:
        lines.append(
            f"{d.value:18}{result.before.dispositions.get(d, 0):>12,}"
            f"{result.after.dispositions.get(d, 0):>12,}"
        )
    lines.append(f"{'verdict':18}{result.before.verdict.value:>12}{result.after.verdict.value:>12}")
    lines.append("")
    lines.append(f"{result.changed:,} finding(s) would be decided differently.")
    for change in result.changes[:50]:
        lines.append(
            f"  {change.count:>8,}  {change.rule}: {change.before} -> {change.after}"
            f"  (e.g. {change.example})"
        )
    if len(result.changes) > 50:
        lines.append(f"  ... and {len(result.changes) - 50} more rule(s)")
    lines.append("")
    lines.append(
        f"Approvals: the {result.approvals_counted:,} the assessment counted, applied to the new "
        "decisions."
    )
    if not result.content_hashes:
        lines.append("No analysis beside the assessment: waivers pinned to content do not apply.")
    lines.append(
        "Only defaults, rules and waivers are previewed. "
        + (
            f"This policy also sets {', '.join(result.sections)}: changes there show only in a "
            "new run."
            if result.sections
            else ""
        )
    )
    lines.append("A preview, not evidence: nothing was checked again or written.")
    return "\n".join(lines) + "\n"
