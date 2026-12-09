"""Policy files for the policy screen: read one, and save an edited copy beside it.

The interface never overwrites a policy it did not write: an edit is saved under a new name in
the same folder (so the files it pins, which are relative to it, still resolve), and only a file
this interface saved may be saved over again. Checking and previewing are runs of the command
line, like every other action.
"""

import json
import threading
from pathlib import Path

MAX_POLICY = 512 << 10  # bytes: a policy is a page of YAML; within one request (app.BODY_LIMIT)
_WRITTEN = "policies-written.json"
_SUFFIXES = (".yaml", ".yml")


class PolicyError(Exception):
    """A policy file that cannot be read or saved as asked."""


class Policies:
    def __init__(self, state: Path) -> None:
        self._record = state / _WRITTEN
        self._lock = threading.Lock()

    def _written(self) -> set[str]:
        try:
            data = json.loads(self._record.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        return {str(p) for p in data} if isinstance(data, list) else set()

    def read(self, path: Path) -> dict[str, object]:
        if not path.is_file():
            raise PolicyError(f"{path} is not a file")
        if path.stat().st_size > MAX_POLICY:
            raise PolicyError(f"{path} is larger than a policy should be (512 KiB)")
        try:
            text = path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyError(f"cannot read {path}: {exc}") from exc
        return {"path": str(path), "text": text, "saveAs": str(self.save_as(path))}

    def save_as(self, path: Path) -> Path:
        """Where an edit of ``path`` is saved: itself if this interface wrote it, else the first
        free ``NAME-edited[-N].yaml`` beside it."""
        resolved = path.resolve()
        if str(resolved) in self._written():
            return path
        stem = path.stem.removesuffix("-edited")
        for n in range(1, 1000):
            candidate = path.with_name(f"{stem}-edited{'' if n == 1 else f'-{n}'}{path.suffix}")
            if not candidate.exists() or str(candidate.resolve()) in self._written():
                return candidate
        raise PolicyError("no free name beside the policy")

    def save(self, path: Path, text: str) -> dict[str, object]:
        if path.suffix.lower() not in _SUFFIXES:
            raise PolicyError("a policy file ends in .yaml or .yml")
        if "\0" in text or len(text.encode("utf-8")) > MAX_POLICY:
            raise PolicyError("the policy text is not usable")
        if not path.parent.is_dir():
            raise PolicyError(f"{path.parent} is not a folder")
        with self._lock:
            written = self._written()
            resolved = str(path.resolve())
            if path.exists() and resolved not in written:
                raise PolicyError(
                    f"{path} exists and this interface did not write it: save under a new name"
                )
            temporary = path.with_name(f".{path.name}.saving")
            temporary.write_bytes(text.encode("utf-8"))
            temporary.replace(path)
            written.add(resolved)
            self._record.write_text(json.dumps(sorted(written), indent=2), encoding="utf-8")
        return {"path": str(path)}
