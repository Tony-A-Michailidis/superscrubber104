# 29. Java, Go, Rust and .NET

> **Status: implemented.** Spec: [§4](04-artifact-coverage.md) (software, language environments), [§3](03-core-concepts.md) (units). Python and npm, which came first, are in [20](20-software-and-agents.md).

For a build or restore on the high side to work, everything the lockfile pins has to be in the delivery, and it has to be exactly what was pinned. Each ecosystem handler reads its lockfiles and its packages. One shared assembler, `superscrubber104/units/locked_env.py`, then decides resolvability and hashes in the same way for all four.

## 29.1 The shared model

Handlers make two kinds of claim:

* **`lockfile`**: requirements `{name, version, hashes, vendored}`. Hashes are `"<algorithm>:<value>"`, in hex for sha256/sha512/sha1 and as-is for Go's `h1:`. The unit root is the lockfile itself: a Gradle project has both `gradle.lockfile` and `verification-metadata.xml`, and each is its own unit.
* **`distribution`**: something in the delivery that satisfies a requirement, `{name, version, hashes, bomRef}`.

A requirement is resolved by a distribution with the same name and version. When both record a hash with the same algorithm, one must match. A mismatch is `environment.lock.hash-mismatch`, final: the lockfile travelled with the content, and the build tool would refuse it too. A requirement nothing satisfies is `environment.lock.unresolvable`. A requirement with a hash that nothing can be compared with is counted as `hashUnverifiable`. Units: `jvm-environment`, `go-environment`, `rust-environment`, `dotnet-environment`. Each lists every requirement, vendored or not, as a purl in its `declared` attribute, which `plugins.osv` matches advisories against ([21](21-scanners-and-basics.md)).

Two cross-cutting rules:

* **`package.checksum-mismatch`** (final): a package differs from a checksum its own tooling recorded beside it: NuGet's `.nupkg.sha512`, Go's `.ziphash`, a Gradle cache directory named after the file's sha1, or cargo's `.cargo-checksum.json`. Sidecar checksums published with an artifact (Maven's `.sha1`/`.sha256`/`.sha512`/`.md5`) are publishers' checksum lists and are checked for any file by the upstream handler ([27.5](27-vendor-trust.md)): a mismatch there is `upstream.checksum-mismatch`, and a match gives a `checksum`-level verification.
* **`package.build-hooks`** (medium): code that runs at build or install time, recorded for review. This covers Cargo build scripts and procedural macros, MSBuild `.targets`/`.props` under `build/`, and NuGet PowerShell scripts.

Lockfiles and packages inside archives are read the same way, so a source tree delivered as a zip still forms its units. Everything a handler decompresses itself is read through a cap (`archive.capped`): a module zip up to Go's own 500 MiB limit, a crate up to 512 MiB expanded, a provider package up to 4 GiB. A package that cannot be read satisfies no requirement, so its lockfile reports it as unresolvable.

## 29.2 Go

| Input | What is read |
|---|---|
| `go.sum` | every `module version h1:` (the module zip) and `module version/go.mod h1:` line |
| `vendor/modules.txt` next to it | the vendored modules; with it, these are the requirements and they count as resolved (`-mod=vendor`), and go.sum's other lines are not needed |
| `.../cache/download/<module>/@v/<version>.zip`, `.mod`, `.ziphash` | a module cache (`GOMODCACHE`, or a file-based `GOPROXY`); `!x` path escapes are undone. Inside an archive the `.ziphash` and `vendor/modules.txt` are read from the same archive; a `.ziphash` that cannot be read (over 4 KiB, a name held twice) is recorded as not assessed, and a `replace` directory outside the archive cannot be checked from inside it, also not assessed |

`h1:` is Go's dirhash: the sha256 of the lines `"<sha256>  <name>\n"` for each file in the module zip, sorted by name, in base64. It is computed from the zip as the go command does (`formats/golang.py`). It was checked against `sum.golang.org` for a real module, for both the zip and the `go.mod` hash. Components: `pkg:golang/<module>@<version>`.

Without vendoring, go.sum can list more modules than one build needs, so `unresolvable` is conservative. Run `go mod download` on the low side before packing.

## 29.3 Rust

* **`Cargo.lock`** (v1 to v4): registry and git packages are requirements. Registry packages carry the sha256 of the `.crate` (`checksum`, or `[metadata]` in v1). Path packages are local source and are skipped.
* **`.crate`** files (a local registry or a directory of downloads) are hashed. Their `Cargo.toml` is read for `build` and `lib.proc-macro`, and a top-level `build.rs` is noted.
* **`cargo vendor` directories**: `.cargo-checksum.json` records every file's sha256 and the original crate's. Modified or missing files are `package.checksum-mismatch`, since cargo itself would refuse them. The recorded crate hash is matched against `Cargo.lock`. Inside an archive the crate's files are read from the same archive (until 2026-12-16 a vendored crate in an archive was not recognised at all); a listed file that cannot be read there is recorded as not assessed.

Checked against `itoa 1.0.11` (its `.crate` sha256 equals the crates.io index `cksum`) and `serde_derive 1.0.200` (reported as a procedural macro). Components: `pkg:cargo/<name>@<version>`, with the licence from the manifest.

## 29.4 .NET

* **`packages.lock.json`**: each package per target framework with `resolved` and `contentHash`, the base64 sha512 of the `.nupkg`. `Project` entries are skipped. Names are case-insensitive. Versions are normalised as NuGet does (`1.0` → `1.0.0`, a zero fourth part dropped, build metadata removed).
* **`.nupkg`**: identity, authors and licence come from the `.nuspec` (the licence only when it is declared as an SPDX expression, not when it names a file). Build hooks are listed, and a `.nupkg.sha512` beside the package (the global packages folder) is checked. A signature (`.signature.p7s`) is verified statically (`handlers/packages/nugetsign.py`): the package digest its content names is recomputed, streamed, over the package as it was before the signature was added (every byte up to the signature entry, the central directory without its record, the end record adjusted), and the CMS signature must reach a certificate pinned as `type: x509` for `package.nuget`. It is checked first, from the zip's directory alone, so an altered package is `package.signature.invalid` even when its content can no longer be read. A signature that is not the last entry is invalid; a ZIP64 package or an unreadable signature is not assessed. Repository countersignatures and timestamps are not verified: the primary signature decides. Checked on a real package from nuget.org (Humanizer.Core 2.14.1): the digest matches the one its author signed.

Checked against `Newtonsoft.Json 13.0.3`: the computed content hash equals `packageHash` in nuget.org's catalog. Components: `pkg:nuget/<id>@<version>`.

## 29.5 Java

* **Jars, wars, aars and poms**: identity comes from the jar's single `META-INF/maven/**/pom.properties`, the pom (with its parent for the group and version), the Gradle cache layout, or, for a jar without `pom.properties` in a Maven layout, the `.pom` beside it. A shaded jar carries the `pom.properties` of everything merged into it: each is listed as a component, so the merged libraries are checked for known vulnerabilities, but the jar's own identity is unknown. A jar or pom whose identity cannot be established (none recorded, shaded, a `pom.properties` or pom too large or incomplete, no pom beside it) is named by its SHA-1 from a pinned Maven index if the policy configures one (`plugins.maven-index`, Trivy's Java database, [21](21-scanners-and-basics.md)); the handler records the SHA-1 for it. A jar the index cannot name records `vuln.component.known` and `vuln.component.advisory` as not assessed on it, with the reason (a pom, `vuln.component.known` only): without an identity no vulnerability database can match it. A jar signature is verified statically (`handlers/packages/jarsign.py`, CMS in `formats/cms.py`): the CMS signature (`META-INF/X.RSA`, `.DSA`, `.EC`) over the signature file, against a certificate pinned as `type: x509` for `package.jar` (the chain is checked link by link; validity only at a signed signing time); the signature file's digest of the manifest (or of each manifest section); and every entry's digest in the manifest. Altered content is `package.signature.invalid` (final), a chain to no pinned certificate is `package.signature.untrusted`, and an entry the signature does not cover is `package.signature.missing`. Not covered: an entry the manifest does not list or lists without a digest, a manifest section a signature file without a whole-manifest digest does not list, an entry only an unpinned signer covers (once one signer is pinned, only its coverage counts), and a name the jar holds twice (which copy was signed is anyone's guess). An unreadable signature block is not assessed. Checked on a real signed jar (Bouncy Castle's provider from Maven Central, DSA, chained to Oracle's JCE code-signing CA). Detached `.asc` signatures from Maven Central are verified by the upstream handler ([27.5](27-vendor-trust.md)) against keys pinned for `file.signed`.
* **Maven repository layout**: sidecar checksums are checked by the upstream handler, like those of any other file.
* **Gradle cache** (`files-2.1/<group>/<artifact>/<version>/<sha1>/<file>`): the directory name is the file's sha1 and is checked.
* **`gradle.lockfile`**: versions only. **`gradle/verification-metadata.xml`**: versions and hashes per artifact file. Requirements name components (`group:artifact`) or files (`group:artifact:file`), and each jar or pom claims both.

Checked against `commons-io 2.16.1` from Maven Central: the jar and pom match their `.sha1` files. Components: `pkg:maven/<group>/<artifact>@<version>`.

## 29.6 Limits

* `pom.xml` dependency lists are not resolved. Without a lockfile, versions come from parents, BOMs, properties and ranges, which needs a Maven resolver. Use Gradle locking or verification metadata, or ship a resolved repository with checksums.
* NuGet repository countersignatures are verified over the author's signature, to a certificate pinned for `package.nuget.repository` (with none pinned, a recorded gap); RFC 3161 timestamps are verified to a timestamp authority pinned for `timestamp`, and their time is the one certificate validity is checked at. Without a signed or trusted time, validity is a recorded gap.
* `go.work`, `replace` directives pointing outside the delivery, and Cargo `[patch]` sections are not interpreted.
* Conda, Ruby gems, PHP Composer and Swift are not covered yet. Their files are still inventoried, hashed and scanned as unclassified or generic archives.
