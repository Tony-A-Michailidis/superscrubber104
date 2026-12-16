"""Python bytecode (``.pyc``) checked against the source delivered beside it.

The interpreter runs a ``.pyc`` in ``__pycache__`` instead of its source whenever the header
matches the source (size and timestamp, or a hash), and an *unchecked-hash* ``.pyc`` always. A
``.pyc`` named after its module (``mod.pyc`` beside where ``mod.py`` would be) is imported with no
source at all. Reviewers and scanners read the source; what runs is the bytecode. So the source is
compiled here (never run: ``compile`` only parses and generates code) the way ``py_compile`` does,
with the file name and optimisation level the ``.pyc`` records, and the two code objects are
compared as read by :mod:`superscrubber104.formats.pyc`, never by ``marshal.loads``.

Bytecode for another Python version (another magic number) cannot be compared by this
interpreter's compiler: recorded as not assessed. Checked on real environments: every ``.pyc`` of
a CPython 3.12 standard library and a container image's site-packages compiled to the same code.
"""

import importlib.util
import marshal
import posixpath
import warnings
from typing import Any

from superscrubber104 import __version__
from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import Subject, ToolRef
from superscrubber104.formats import pyc
from superscrubber104.handlers.common import TooLarge, full_path, name_of, read_bytes

TOOL = ToolRef("superscrubber104.bytecode", __version__)
KIND = "python.bytecode"
MISMATCH = "python.bytecode.mismatch"
NO_SOURCE = "python.bytecode.no-source"
_LIMIT = 256 << 20
_COMPILE_ERRORS = (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError)


def _source_name(view: ArtifactView) -> tuple[str, str, int | None]:
    """Where the source would be, how the bytecode is placed, and its optimisation level (None:
    any, as a legacy ``.pyc`` does not say)."""
    path = full_path(view.ref)
    name = name_of(view.ref)
    folder = posixpath.basename(posixpath.dirname(path))
    cached = pyc.CACHED.match(name)
    if folder == "__pycache__" and cached:
        opt = cached["opt"]
        return f"../{cached['stem']}.py", "__pycache__", int(opt) if opt else 0
    if name.lower().endswith(".pyc"):
        return f"{name[:-4]}.py", "module", None
    return "", "other", None


def _code_path(ours: Any, theirs: Any) -> str | None:
    """The qualified name of the innermost code object that differs, if the trees are code."""
    if not (ours[0] == theirs[0] == "code"):
        return None
    name = theirs[2][7]
    label = name[1] if name[0] == "str" else "?"
    if ours[1:2] != theirs[1:2] or ours[3:] != theirs[3:]:
        return label
    for index, (mine, other) in enumerate(zip(ours[2], theirs[2], strict=True)):
        if mine == other:
            continue
        if index == 1 and mine[0] == other[0] == "tuple" and len(mine[1]) == len(other[1]):
            for a, b in zip(mine[1], other[1], strict=True):
                if a != b and a[0] == b[0] == "code":
                    return _code_path(a, b) or label
        return label
    return label


def _stale(header: pyc.Header, source: bytes) -> str:
    """Whether the header still describes the source: if not, a checking interpreter would
    recompile instead of running this bytecode (an unchecked-hash .pyc is run regardless)."""
    if header.hash_based:
        return "no" if importlib.util.source_hash(source) == header.source_hash else "yes"
    if header.source_size != len(source) & 0xFFFFFFFF:
        return "yes"
    return "unknown"  # the timestamp needs the source's modification time, which is not kept


class BytecodeHandler:
    name = "bytecode"
    version = "1"
    kinds = frozenset({KIND})

    def detect(self, artifact: ArtifactView) -> Detection | None:
        head = artifact.head(16)
        if name_of(artifact.ref).lower().endswith(".pyc"):
            return Detection(KIND, 100 if pyc.looks_like(head) else 60)
        if head[:4] == pyc.MAGIC and pyc.looks_like(head):
            return Detection(KIND, 90)  # ``python <file>`` runs any file with this magic
        return None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        subject = Subject.of_artifact(artifact.ref)
        relative, placement, optimize = _source_name(artifact)
        try:
            data = read_bytes(artifact, _LIMIT)
            header = pyc.header(data)
        except (TooLarge, pyc.PycError, OSError, *ARCHIVE_ERRORS) as exc:
            ctx.recorder.not_assessed(
                (MISMATCH, NO_SOURCE), subject, tool=TOOL, reason=f"unreadable bytecode: {exc}"
            )
            return Inspection(kind=KIND)
        meta: dict[str, object] = {
            "magic": pyc.version_of(header.magic),
            "validation": header.validation,
            "placement": placement,
        }
        attributes = {"validation": header.validation, "placement": placement}
        source_view = artifact.nearby(relative) if relative else None
        if source_view is None:
            ctx.recorder.fail(
                NO_SOURCE,
                subject,
                tool=TOOL,
                detail={"expectedSource": relative or None},
                attributes={
                    **attributes,
                    "importedWithoutSource": "no" if placement == "__pycache__" else "yes",
                },
            )
            return Inspection(kind=KIND, metadata={"pyc": meta})
        ctx.recorder.passed(NO_SOURCE)
        meta["source"] = relative
        self._compare(artifact, ctx, data, header, source_view, optimize, attributes)
        return Inspection(kind=KIND, metadata={"pyc": meta})

    def _compare(
        self,
        artifact: ArtifactView,
        ctx: Context,
        data: bytes,
        header: pyc.Header,
        source_view: ArtifactView,
        optimize: int | None,
        attributes: dict[str, str],
    ) -> None:
        subject = Subject.of_artifact(artifact.ref)
        if header.magic != pyc.MAGIC:
            ctx.recorder.not_assessed(
                (MISMATCH,),
                subject,
                tool=TOOL,
                reason=f"compiled for another Python (magic {pyc.version_of(header.magic)}, "
                f"this interpreter's is {pyc.version_of(pyc.MAGIC)}), so it was not compared "
                "with its source",
            )
            return
        try:
            theirs = pyc.canonical(data[16:])
            source = read_bytes(source_view, _LIMIT)
        except (TooLarge, pyc.PycError, OSError, *ARCHIVE_ERRORS) as exc:
            ctx.recorder.not_assessed(
                (MISMATCH,), subject, tool=TOOL, reason=f"not compared: {exc}"[:300]
            )
            return
        filename = pyc.filename_of(theirs)
        if filename is None:
            ctx.recorder.not_assessed(
                (MISMATCH,), subject, tool=TOOL, reason="the bytecode holds no module code object"
            )
            return
        ours = None
        for level in (optimize,) if optimize is not None else (0, 1, 2):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    code = compile(source, filename, "exec", dont_inherit=True, optimize=level)
                candidate = pyc.canonical(marshal.dumps(code))
            except _COMPILE_ERRORS as exc:
                ctx.recorder.not_assessed(
                    (MISMATCH,),
                    subject,
                    tool=TOOL,
                    reason=f"its source does not compile here: {type(exc).__name__}: {exc}"[:300],
                )
                return
            except pyc.PycError as exc:  # our own compiler's output: a reader limit was reached
                ctx.recorder.not_assessed(
                    (MISMATCH,), subject, tool=TOOL, reason=f"not compared: {exc}"[:300]
                )
                return
            if candidate == theirs:
                ctx.recorder.passed(MISMATCH)
                return
            ours = ours or candidate
        ctx.recorder.fail(
            MISMATCH,
            subject,
            tool=TOOL,
            detail={"source": source_view.ref.display, "differsIn": _code_path(ours, theirs)},
            attributes={**attributes, "stale": _stale(header, source)},
        )
