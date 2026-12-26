"""What superscrubber104 contributes as evidence for each control in the built-in catalogue.

These are statements of what the tool does, not statements that a control is satisfied: that is
the assessor's judgement for a whole system. Review each one before publishing evidence for an
assessment. A control this edition has no rules for says so.
"""

_NONE = "No checks in this edition."

PROVIDED = {
    "AC-4": "The transfer's declared source and destination, checked against the receiving side's "
    "identity; links and setuid members that would reach outside the delivery.",
    "AC-6": _NONE,
    "AU-10": "Signed statement over the manifest, analysis, assessment and request; signed "
    "approvals and overrides; signed receipts and a hash-chained ledger.",
    "CM-2": _NONE,
    "CM-3": "Transfer request, approvals with written justifications, policy digest changes "
    "logged on import.",
    "CM-4": _NONE,
    "CM-6": "Pinned signers, path length and artifact size limits from the policy.",
    "CM-7": "Special files, devices and setuid or setgid bits, on disk and in archives.",
    "CM-8": "Inventory: manifest of every file with hashes; files the request does not declare, "
    "or declares and are missing; unclassified content.",
    "CM-10": _NONE,
    "CM-11": _NONE,
    "IA-5": _NONE,
    "MP-5": "Chain-of-custody log, per-file and per-chunk hashes, bundle descriptor.",
    "RA-5": "Required scanners that are missing are reported; this edition runs none.",
    "SA-11": _NONE,
    "SA-22": _NONE,
    "SC-7": "Bundles addressed to another enclave or from an unaccepted source; archives that "
    "expand beyond their ratio.",
    "SC-17": _NONE,
    "SC-28": _NONE,
    "SI-2": "Bundles older than the policy's maximum age.",
    "SI-3": "Hostile archive members (path traversal, link escape, encryption, duplicates) and "
    "archive bombs, found without extracting anything.",
    "SI-7": "Integrity: per-file and per-chunk hashes, our signature over the statement, replay "
    "and ordering against the ledger, hostile member names.",
    "SI-10": _NONE,
    "SR-3": "Bundles from sources the receiving side does not accept.",
    "SR-4": "The packing key, checked against the keys the receiving side pins.",
    "SR-10": "Archives inspected statically, with what could not be read reported.",
    "SR-11": _NONE,
}
