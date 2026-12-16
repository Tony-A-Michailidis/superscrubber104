"""Go: ``go.sum`` as a lockfile, the module cache, and vendored modules.

* ``go.sum`` lists the ``h1:`` hash of every module zip and ``go.mod`` the build may need. Without a
  ``vendor/`` directory, each must be in a module cache in the delivery
  (``.../pkg/mod/cache/download/<module>/@v/<version>.zip``, as ``GOFLAGS=-mod=mod GOPROXY=off``
  or a file-based ``GOPROXY`` would read it). With ``vendor/modules.txt`` the vendored modules are
  what the build uses, and go.sum's other entries are not needed.
* Module cache zips and ``.mod`` files are hashed the way the go command does (``h1:``); a
  ``.ziphash`` beside a zip is compared too.
"""

import posixpath
from urllib.parse import quote

from superscrubber104 import __version__
from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import Subject, ToolRef, UnitKind
from superscrubber104.formats.golang import (
    ZipHashError,
    cache_entry,
    local_replacements,
    mod_hash,
    parse_go_sum,
    parse_modules_txt,
    zip_hash,
)
from superscrubber104.handlers.common import (
    TooLarge,
    full_path,
    name_of,
    read_bytes,
    read_text,
    unreadable,
)
from superscrubber104.handlers.packages.locked import (
    component,
    distribution_claim,
    lockfile_claim,
    requirement,
)
from superscrubber104.walker import member_target

TOOL = ToolRef("superscrubber104.go", __version__)
KIND = UnitKind.GO_ENVIRONMENT
_MOD_LIMIT = 16 << 20


def go_purl(module: str, version: str) -> str:
    return f"pkg:golang/{quote(module, safe='/')}@{quote(version, safe='')}"


def _kind(view: ArtifactView) -> str | None:
    if name_of(view.ref) == "go.sum":
        return "go.sum"
    entry = cache_entry(full_path(view.ref))
    if entry is not None and entry[2] == "zip":
        return "go.module-zip"
    if entry is not None and entry[2] == "mod":
        return "go.module-mod"
    return None


def _check_local(view: ArtifactView, ctx: Context, replaced: list[tuple[str, str]]) -> None:
    """A module replaced by a local directory is source in the delivery, so the directory must
    be delivered: missing is a finding. Inside an archive it is looked for in the same archive;
    a directory outside the archive cannot be checked from inside it, a gap."""
    for module, path in replaced:
        subject = Subject.of_artifact(view.ref, locator=f"replace {module}")
        target = posixpath.join(path, "go.mod")
        if view.ref.member and not path.startswith("/") and member_target(view.ref, target) is None:
            ctx.recorder.not_assessed(
                ("environment.lock.unresolvable",),
                subject,
                tool=TOOL,
                reason=f"{module} is replaced by {path}, outside the archive it is in",
            )
        elif path.startswith("/") or view.nearby(target) is None:
            ctx.recorder.fail(
                "environment.lock.unresolvable",
                subject,
                tool=TOOL,
                detail={
                    "module": module,
                    "replacedBy": path,
                    "what": "local directory not delivered",
                },
            )
        else:
            ctx.recorder.passed("environment.lock.unresolvable")


class GoHandler:
    name = "go"
    version = "1"
    kinds = frozenset({"go.sum", "go.module-zip", "go.module-mod"})

    def detect(self, artifact: ArtifactView) -> Detection | None:
        kind = _kind(artifact)
        return Detection(kind, 90) if kind else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        kind = _kind(artifact) or "go.module-zip"
        if kind == "go.sum":
            return self._go_sum(artifact, ctx)
        module, version, _ = cache_entry(full_path(artifact.ref)) or ("", "", "")
        if kind == "go.module-mod":
            if artifact.size > _MOD_LIMIT:  # never skipped: its hash cannot be checked, a gap
                unreadable(
                    ctx,
                    artifact,
                    TOOL,
                    ("environment.lock.", "package.checksum-mismatch"),
                    f"go.mod is implausibly large ({artifact.size} bytes) and was not hashed",
                )
                summary = {"module": module, "error": "go.mod is implausibly large"}
                return Inspection(kind=kind, metadata={"goModule": summary})
            digest = mod_hash(read_bytes(artifact, _MOD_LIMIT))
            claim = distribution_claim(artifact, KIND, "go", f"{module}/go.mod", version, [digest])
            return Inspection(
                kind=kind,
                metadata={"goModule": {"module": module, "version": version}},
                claims=(claim,),
            )
        try:
            with artifact.open() as stream:
                digest = zip_hash(stream)
        except ZipHashError as exc:
            # Without its hash the zip satisfies no go.sum line: the lockfile's unit reports it
            # as unresolvable.
            return Inspection(
                kind=kind, metadata={"goModule": {"module": module, "error": str(exc)[:300]}}
            )
        sibling = artifact.nearby(f"{name_of(artifact.ref).removesuffix('.zip')}.ziphash")
        recorded = None
        if sibling is not None:
            try:
                recorded = read_bytes(sibling, 4096).decode("ascii", "replace").strip()
            except (TooLarge, *ARCHIVE_ERRORS) as exc:  # a .ziphash holds one line
                unreadable(
                    ctx,
                    artifact,
                    TOOL,
                    ("package.checksum-mismatch",),
                    f"the .ziphash beside it could not be read: {exc}",
                )
        if recorded is not None and sibling is not None:
            if recorded != digest:
                ctx.recorder.fail(
                    "package.checksum-mismatch",
                    Subject.of_artifact(artifact.ref),
                    tool=TOOL,
                    detail={
                        "recordedIn": name_of(sibling.ref),
                        "algorithm": "h1",
                        "recorded": recorded,
                        "actual": digest,
                    },
                )
            else:
                ctx.recorder.passed("package.checksum-mismatch")
        purl = go_purl(module, version)
        part = component(artifact, module, version, purl)
        claim = distribution_claim(artifact, KIND, "go", module, version, [digest], part.bom_ref)
        return Inspection(
            kind=kind,
            metadata={"goModule": {"module": module, "version": version, "h1": digest}},
            components=(part,),
            claims=(claim,),
        )

    def _go_sum(self, view: ArtifactView, ctx: Context) -> Inspection:
        try:
            entries = parse_go_sum(read_text(view, 64 << 20))
            modules_txt = view.nearby("vendor/modules.txt")
            vendored = read_text(modules_txt, 64 << 20) if modules_txt is not None else None
        except (TooLarge, *ARCHIVE_ERRORS) as exc:
            unreadable(
                ctx, view, TOOL, ("environment.lock.",), f"go.sum or vendor/modules.txt: {exc}"
            )
            return Inspection(kind="go.sum", metadata={"goSum": {"error": str(exc)[:300]}})
        if vendored is not None:
            _check_local(view, ctx, local_replacements(vendored))
            hashes = {(e.module, e.version): e.hash for e in entries if not e.go_mod}
            requirements = [
                requirement(
                    module,
                    version,
                    [h] if (h := hashes.get((module, version))) else [],
                    vendored=True,
                )
                for module, version in parse_modules_txt(vendored)
            ]
            mode = "vendor"
        else:
            requirements = [
                requirement(f"{e.module}/go.mod" if e.go_mod else e.module, e.version, [e.hash])
                for e in entries
            ]
            mode = "module-cache"
        claim = lockfile_claim(view, KIND, "go", "go.sum", requirements)
        summary = {"entries": len(entries), "mode": mode, "requirements": len(requirements)}
        return Inspection(kind="go.sum", metadata={"goSum": summary}, claims=(claim,))
