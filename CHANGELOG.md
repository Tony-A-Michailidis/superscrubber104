# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change the command line, the policy schema or the bundle format (`superscrubber104/v1alpha1`).

## [Unreleased]

### Changed

- This repository is now the community edition: the transfer core. It keeps `keygen`, `pack`, `verify`, `approve`, `ledger adjust-clock`, `rules`, `policy check` and `policy sign`, `request init` and `request show`, and `report` (Markdown and JSON). Bundles are hashed per file and per chunk and signed; verify re-hashes and re-inspects everything with the receiving side's own policy and keys; a hash-chained ledger catches replays; zip and tar archives are inspected without being extracted; and every finding is mapped to NIST SP 800-53 Rev 5 controls.
- Content-aware inspection (AI models, software packages, containers, infrastructure code and more), external scanners, vendor signature checks, multi-volume and delta bundles, staging, patching, evaluation and the web interface are not part of this edition. 7z and RAR archives are recorded and hashed, with their members not assessed.
