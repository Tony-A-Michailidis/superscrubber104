"""Plain-language help for every policy setting, for people editing a policy.

Keys are setting paths: ``.`` between keys, ``[]`` for any item of a list, ``*`` for a name the
site chooses (a plugin, an allowlist, a severity). Every key the policy parser reads has an entry
(``tests/core/test_policy_help.py`` checks), so the interface can put help beside each one.

``PREVIEWED`` lists the sections whose changes ``superscrubber104 policy what-if`` can show on
evidence already gathered: they decide findings. Every other section changes what is checked,
trusted or reported, which only a new run shows.
"""

import re
from collections.abc import Mapping

PREVIEWED = frozenset({"defaults", "rules", "waivers"})

POLICY_HELP: Mapping[str, str] = {
    # --- the document -----------------------------------------------------------------------
    "apiVersion": "The schema version: superscrubber104/v1alpha1.",
    "kind": "Always Policy.",
    "metadata": "The policy's name and version, recorded with every assessment it decides.",
    "metadata.name": "A name for this policy, e.g. enclave-b-import.",
    "metadata.version": "Your own version of it, e.g. 2026.12.1. Quote it so YAML keeps it text.",
    "extensions": "Free-form settings this version ignores; still covered by the policy's digest.",
    # --- who this side is ---------------------------------------------------------------------
    "identity": "Who owns this policy. A bundle addressed to another enclave, or from a source "
    "not accepted here, is refused, and nothing can override that.",
    "identity.enclave": "This side's name. Bundles must be addressed to it (their transfer "
    "request's destination).",
    "identity.acceptSources": "The networks bundles may come from (their transfer request's "
    "source).",
    "transfer": "Limits on bundles in transit.",
    "transfer.maxBundleAge": "A bundle signed longer ago than this (e.g. 30d) is treated as a "
    "possible replay and refused.",
    "transfer.clockTolerance": "Allowance for clock drift between the two sides (default 10m).",
    # --- keys -----------------------------------------------------------------------------------
    "trust": "The keys this side trusts: people and systems that sign, and vendors and "
    "publishers whose signatures prove content genuine.",
    "trust.signers": "Keys that sign bundles, approvals and receipts. keygen prints the lines to "
    "paste here.",
    "trust.signers[].keyId": "The key's full fingerprint (ed25519:...); must match the key file.",
    "trust.signers[].publicKey": "The public key file, relative to this policy.",
    "trust.signers[].sha256": "The key file's SHA-256: a changed file is refused.",
    "trust.signers[].holder": "Who holds the key. Quorums count distinct holders, not keys, so "
    "one person with two keys is still one approver.",
    "trust.signers[].roles": "What the key may sign: pack (bundles), approve (approvals of "
    "findings), receipt (import receipts).",
    "trust.signers[].sources": "The networks this key may pack for; empty means any.",
    "trust.signers[].validFrom": "Signatures before this date are not trusted.",
    "trust.signers[].validUntil": "Signatures after this date are not trusted.",
    "trust.signers[].revoked": "true: nothing this key signs is trusted.",
    "trust.upstream": "Vendor and publisher keys, for the genuineness of what is delivered "
    "(package signatures, model signatures, checksum lists).",
    "trust.upstream[].name": "A name for the key, shown in findings.",
    "trust.upstream[].type": "gpg, x509, sigstore (Sigstore's trusted_root.json) or checksum-list.",
    "trust.upstream[].file": "The key file, relative to this policy.",
    "trust.upstream[].sha256": "The key file's SHA-256: a changed file is refused.",
    "trust.upstream[].scope": "The kinds of artifact this key may vouch for, e.g. package.rpm, "
    "model.*.",
    "trust.upstream[].fingerprints": "The (sub)keys inside the file that are acceptable; empty "
    "means all.",
    "trust.upstream[].identities": "Sigstore only, required: the signing certificates' "
    "identities (globs).",
    "trust.upstream[].issuers": "Sigstore only: the identity providers accepted.",
    "trust.upstream[].validFrom": "Signatures before this date are not trusted.",
    "trust.upstream[].validUntil": "Signatures after this date are not trusted.",
    "trust.upstream[].revoked": "true: nothing this key signs is trusted.",
    "trust.minimum": "The weakest proof of genuineness accepted per kind of artifact, e.g. "
    "package.rpm: signature.",
    "trust.minimum.*": "A trust level, strongest first: signature, pinned-checksum, checksum, "
    "asserted, none.",
    # --- how findings are decided ---------------------------------------------------------------
    "defaults": "How a finding is decided when no rule below matches it.",
    "defaults.severity": "The decision for a failed check, by its severity.",
    "defaults.severity.*": "block, require-approval, warn or allow.",
    "defaults.notAssessed": "The decision when a check could not run (a scanner missing, a file "
    "that could not be read). Never dropped: at least recorded. Default require-approval: "
    "a check that could not run proved nothing. A check on the transfer itself "
    "(replay, destination, age, a delta's base) that could not run always needs approval.",
    "defaults.error": "The decision when a check crashed. Never lower than require-approval "
    "unless a waiver applies.",
    "defaults.approvals": "Distinct approvers needed to clear a require-approval finding.",
    "defaults.overrideApprovals": "Distinct approvers needed to override a blocker. The packer "
    "never counts.",
    "rules": "Exceptions to the defaults, per rule. The first rule that matches a finding "
    "decides it. Integrity and authenticity failures are beyond any rule.",
    "rules[].rule": "The rule id it applies to; globs allowed, e.g. model.pickle.* (see the "
    "rule reference).",
    "rules[].paths": "Optional: only findings on these paths (globs over artifact or unit paths).",
    "rules[].where": "Optional: only findings whose attributes match, e.g. kev: 'true'.",
    "rules[].disposition": "The decision when the check fails: block, require-approval, warn or "
    "allow.",
    "rules[].notAssessed": "The decision when the check could not run, e.g. block so a scanner "
    "must have run.",
    "rules[].error": "The decision when the check crashed.",
    "rules[].approvals": "Distinct approvers this rule needs, instead of the default.",
    "rules[].overridable": "false: a block from this rule is final here; no approval overrides it.",
    "waivers": "Standing, expiring exceptions for one rule on one thing, e.g. a known issue "
    "accepted until a date. A waived finding is allowed and stays in the evidence.",
    "waivers[].id": "A unique id, e.g. W-2026-007, quoted in the evidence.",
    "waivers[].rule": "Exactly one rule id; no globs.",
    "waivers[].subject": "The artifact it covers (its path in the delivery).",
    "waivers[].sha256": "Optional: the content it covers; the waiver lapses if the content "
    "changes.",
    "waivers[].where": "Optional: only findings whose attributes match, e.g. cve: CVE-2026-0001.",
    "waivers[].justification": "Why it is acceptable; recorded with each finding it waives.",
    "waivers[].approvedBy": "Who approved the waiver (a key id).",
    "waivers[].expires": "Required: the date it lapses. Expired waivers are reported.",
    # --- what is checked ------------------------------------------------------------------------
    "licences": "Which licences are acceptable. Applies when the delivery is checked.",
    "licences.allow": "Licences allowed (SPDX ids; globs allowed).",
    "licences.requireApproval": "Licences a reviewer must approve.",
    "licences.deny": "Licences refused. Deny wins over allow.",
    "licences.unknown": "The decision when no licence can be found.",
    "allowlists": "Named lists of what may be delivered: python, npm, models, pickle-globals "
    "and others.",
    "allowlists.*": "One list: its mode and its entries, inline or in a pinned file.",
    "allowlists.*.mode": "report: anything not listed is reported; enforce: it is a finding the "
    "policy decides.",
    "allowlists.*.entries": "The entries: names with optional versions, or for models an id "
    "with a revision or digest.",
    "allowlists.*.file": "Or a file of entries, relative to this policy.",
    "allowlists.*.sha256": "The file's SHA-256: a changed file is refused.",
    "limits": "Bounds on what is unpacked and read, so hostile input cannot exhaust the host. "
    "Whatever goes beyond them is recorded, never skipped silently.",
    "limits.archive": "Bounds on archives inside the delivery.",
    "limits.archive.maxDepth": "How deep archives inside archives are opened.",
    "limits.archive.maxMembers": "The most members read from one archive.",
    "limits.archive.maxRatio": "The most expanded bytes per byte of the outermost archive (zip "
    "bombs).",
    "limits.archive.ratioMinBytes": "Archives smaller than this are not judged on ratio.",
    "limits.archive.maxExpandedBytes": "The most bytes expanded from one archive.",
    "limits.maxArtifactBytes": "The largest single file accepted.",
    "limits.maxPathLength": "The longest path accepted.",
    "plugins": "External scanners (ClamAV, Trivy, OSV, Semgrep, Bandit, SkillSpector, KEV and "
    "others), each pinned and checked before it runs. Without one, its checks are recorded as "
    "not assessed.",
    "plugins.*": "One scanner: where it is and what it must match before it may run.",
    "plugins.*.required": "true: if it cannot run, that is itself a failing finding.",
    "plugins.*.path": "The binary or feed file, relative to this policy.",
    "plugins.*.database": "Its signature or rules folder, relative to this policy; never the "
    "host's own.",
    "plugins.*.binarySha256": "The binary's SHA-256: a changed binary is refused.",
    "plugins.*.files": "Its data files and their SHA-256s; unpinned data is refused.",
    "plugins.*.minVersion": "The oldest version accepted.",
    "plugins.*.maxDbAge": "How old its data may be (e.g. 7d); older is reported as stale.",
    "plugins.*.timeout": "How long one run may take (e.g. 2h).",
    "plugins.*.args": "Extra arguments, appended.",
    "plugins.*.versionArgs": "The arguments that make it print its version.",
    "plugins.*.stdin": "true: input goes on standard input.",
    "runtimes": "Model runtimes for superscrubber104 eval, pinned like scanners. The only thing "
    "that ever runs a model.",
    "runtimes.*": "One runtime: the same fields as a scanner.",
    "runtimes.*.required": "true: if it cannot run, that is itself a failing finding.",
    "runtimes.*.path": "The binary, relative to this policy.",
    "runtimes.*.database": "A data folder, relative to this policy.",
    "runtimes.*.binarySha256": "The binary's SHA-256: a changed binary is refused.",
    "runtimes.*.files": "Pinned data files and their SHA-256s.",
    "runtimes.*.minVersion": "The oldest version accepted.",
    "runtimes.*.maxDbAge": "How old its data may be.",
    "runtimes.*.timeout": "How long one run may take.",
    "runtimes.*.args": "Its arguments; {model}, {prompt}, {seed} and others are filled in.",
    "runtimes.*.versionArgs": "The arguments that make it print its version.",
    "runtimes.*.stdin": "true: the prompt goes on standard input.",
    "runtime": "Site rules for runtime profiles.",
    "runtime.compatibility": "Combinations of components that must go together; NVIDIA's "
    "driver table is built in.",
    "runtime.compatibility[].when": "The components that trigger the rule, with version globs.",
    "runtime.compatibility[].requires": "What they need alongside them.",
    "runtime.compatibility[].reason": "Why, shown in the finding.",
    "freshness": "How old security data may be.",
    "freshness.feeds": "Security feeds for superscrubber104 patch, by name (default for the rest).",
    "freshness.feeds.*": "A maximum age, e.g. 7d.",
    "freshness.mirrors": "Package mirror metadata, by format (default for the rest).",
    "freshness.mirrors.*": "A maximum age, e.g. 30d.",
    # --- reporting --------------------------------------------------------------------------------
    "controls": "Which control framework findings are mapped to in the evidence.",
    "controls.framework": "The built-in framework, nist-800-53r5.",
    "controls.catalog": "Or a site catalogue: a pinned file.",
    "controls.catalog.file": "The catalogue file, relative to this policy.",
    "controls.catalog.sha256": "The file's SHA-256: a changed file is refused.",
    "controls.overrides": "Per rule glob, the control ids to report instead of the rule's own. "
    "The first match wins.",
    "controls.overrides.*": "A list of control ids, e.g. [SC-7, AC-4].",
}


def _pattern(key: str) -> re.Pattern[str]:
    parts = []
    for segment in key.split("."):
        name = re.escape(segment.removesuffix("[]")) if segment != "*" else r"[^.\[\]]+"
        if segment.endswith("[]"):
            name += r"\[\d+\]"
        parts.append(name)
    return re.compile(r"\.".join(parts))


_PATTERNS = tuple((_pattern(key), key) for key in POLICY_HELP)


def help_key(path: str) -> str | None:
    """The help entry for a setting's path as the parser names it (``rules[2].where``)."""
    for pattern, key in _PATTERNS:
        if pattern.fullmatch(path):
            return key
    return None
