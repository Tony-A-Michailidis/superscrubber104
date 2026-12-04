"""Progress of a long run, for the people watching it.

Progress is never evidence: it changes no result and nothing in it is signed. ``pack``, ``verify``
and ``model inspect`` emit it when given ``--progress FILE`` (one JSON object per line), and the
front end shows it live (docs/design/36-front-end.md). Paths in events are delivery paths, never
the host's.
"""

import json
import time
from pathlib import Path
from typing import IO, Protocol


class Progress(Protocol):
    def emit(self, event: str, **data: object) -> None: ...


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
