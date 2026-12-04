"""Progress of a long run, for the people watching it.

Progress is never evidence: it changes no result and nothing in it is signed. ``pack``, ``verify``
and ``model inspect`` emit it when given ``--progress FILE`` (one JSON object per line), and the
front end shows it live (docs/design/36-front-end.md). Paths in events are delivery paths, never
the host's.
"""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import IO, Protocol

# A large file reports how far it has been read every this many bytes, so it never looks frozen.
BYTES_STEP = 64 << 20


class Progress(Protocol):
    def emit(self, event: str, **data: object) -> None: ...


class Steps:
    """Named steps of one phase, numbered as they are reported."""

    def __init__(self, progress: "Progress", phase: str, total: int) -> None:
        self._progress, self._phase, self._total, self._index = progress, phase, total, 0

    def __call__(self, label: str) -> None:
        self._index += 1
        self._progress.emit(
            "step", phase=self._phase, index=self._index, total=self._total, label=label
        )


class ScannerSteps:
    """How far a scanner has got: at most one event a second, and always the last one.

    ``total`` and ``size`` are what the scanner was given (files, batches, runs; bytes), so the
    screen can show a real bar; a scanner whose work cannot be counted reports none.
    """

    def __init__(
        self,
        progress: "Progress",
        scanner: str,
        total: int,
        size: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._progress, self._scanner, self._total, self._size = progress, scanner, total, size
        self._clock = clock
        self._last: float | None = None

    def __call__(self, index: int, label: str, done_bytes: int | None = None) -> None:
        now = self._clock()
        if index < self._total and self._last is not None and now - self._last < 1.0:
            return
        self._last = now
        data: dict[str, object] = {"scanner": self._scanner, "index": index, "total": self._total}
        data["label"] = label
        if self._size is not None and done_bytes is not None:
            data["doneBytes"], data["bytes"] = done_bytes, self._size
        self._progress.emit("step", **data)


def watching(progress: "Progress") -> bool:
    """Whether anyone follows the run: work done only for progress (a pre-count) is skipped
    otherwise."""
    return not isinstance(progress, NoProgress)


def byte_meter(
    progress: "Progress", phase: str, path: str, size: int, before: int
) -> Callable[[int], None] | None:
    """A callback for ``hash_stream(on_bytes=...)`` that emits a ``bytes`` event every
    ``BYTES_STEP`` bytes of a large file; None for a small file or when nobody is watching.

    ``before`` is how many bytes of the phase were done before this file, so each event carries
    the phase's running total (``doneBytes``).
    """
    if size < BYTES_STEP or isinstance(progress, NoProgress):
        return None
    done = 0
    next_at = BYTES_STEP

    def tick(count: int) -> None:
        nonlocal done, next_at
        done += count
        if done >= next_at:
            progress.emit(
                "bytes", phase=phase, path=path, done=done, size=size, doneBytes=before + done
            )
            while next_at <= done:
                next_at += BYTES_STEP

    return tick


class NoProgress:
    """The default: nothing is reported."""

    def emit(self, event: str, **data: object) -> None:
        return None


NO_PROGRESS: Progress = NoProgress()


class JsonLinesProgress:
    """Appends each event to a file as one line of JSON, flushed at once so a reader can follow.

    A failure to write is swallowed after the first: watching a run must never break it.
    """

    def __init__(self, path: Path) -> None:
        self._start = time.monotonic()
        self._stream: IO[str] | None = path.open("a", encoding="utf-8")

    def emit(self, event: str, **data: object) -> None:
        if self._stream is None:
            return
        record = {"event": event, "elapsed": round(time.monotonic() - self._start, 3), **data}
        try:
            self._stream.write(json.dumps(record, default=str, sort_keys=True) + "\n")
            self._stream.flush()
        except (OSError, ValueError):
            self.close()

    def close(self) -> None:
        if self._stream is not None:
            try:
                self._stream.close()
            finally:
                self._stream = None
