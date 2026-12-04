"""The interface's requests and answers, with no socket in sight (serve.py owns the socket).

Every answer carries a strict Content Security Policy. Every API call must carry the session
token, come to the loopback address the interface listens on (``Host``), and, when it changes
something, be a JSON ``POST`` from the interface's own origin. Static files come from a fixed
table, never from a path in the URL. Evidence is returned as data; the page never turns it into
HTML (docs/design/36-front-end.md, 36.3).
"""

import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from superscrubber104 import __version__
from superscrubber104.rule_reference import rules_data
from superscrubber104_ui.jobs import JobError, Jobs, to_local

BODY_LIMIT = 1 << 20
BROWSE_LIMIT = 5000  # entries shown in one folder; the rest are counted
ASSESSMENT_LIMIT = 256 << 20
TOKEN_HEADER = "x-session-token"  # noqa: S105 - a header name, not a secret

_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
_SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


@dataclass(frozen=True, slots=True)
class Request:
    method: str
    target: str  # path and query, as sent
    headers: Mapping[str, str]  # names lower-cased
    body: bytes = b""


@dataclass(slots=True)
class Response:
    status: int
    body: bytes = b""
    content_type: str = "application/json"
    headers: list[tuple[str, str]] = field(default_factory=list)


def _json(status: int, value: Any) -> Response:
    return Response(status, json.dumps(value, sort_keys=True).encode("utf-8"))


def _error(status: int, message: str) -> Response:
    return _json(status, {"error": message})


class App:
    def __init__(self, jobs: Jobs, token: str, port: int) -> None:
        self.jobs = jobs
        self._token = token
        self._hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        self._origins = {f"http://{h}" for h in self._hosts}

    def handle(self, request: Request) -> Response:
        response = self._route(request)
        response.headers = [*_SECURITY_HEADERS, *response.headers]
        return response

    def _route(self, request: Request) -> Response:
        # DNS rebinding: a page on another name that resolves here must not reach us.
        if request.headers.get("host", "") not in self._hosts:
            return _error(421, "this interface answers only on its loopback address")
        path = urlsplit(request.target).path
        if path in _STATIC:
            if request.method != "GET":
                return _error(405, "method not allowed")
            name, content_type = _STATIC[path]
            body = resources.files("superscrubber104_ui").joinpath("static", name).read_bytes()
            return Response(200, body, content_type)
        if not path.startswith("/api/"):
            return _error(404, "not found")
        supplied = request.headers.get(TOKEN_HEADER, "")
        if not hmac.compare_digest(supplied.encode(), self._token.encode()):
            return _error(403, "missing or wrong session token")
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin is not None and origin not in self._origins:
                return _error(403, "cross-origin request refused")
            if not request.headers.get("content-type", "").startswith("application/json"):
                return _error(415, "send JSON")
            if len(request.body) > BODY_LIMIT:
                return _error(413, "request too large")
            try:
                body = json.loads(request.body or b"{}")
            except ValueError:
                return _error(400, "the request is not valid JSON")
            if not isinstance(body, dict):
                return _error(400, "send a JSON object")
            return self._post(path, body)
        if request.method == "GET":
            return self._get(path)
        return _error(405, "method not allowed")

    # --- reading --------------------------------------------------------------------------------

    def _get(self, path: str) -> Response:
        parts = path.strip("/").split("/")
        if parts == ["api", "info"]:
            wsl = self.jobs.wsl
            places = [str(Path.home())]
            if wsl:
                places += sorted(str(p) for p in Path("/mnt").glob("?") if p.is_dir())
            return _json(
                200,
                {
                    "version": __version__,
                    "cwd": str(Path.cwd()),
                    "home": str(Path.home()),
                    "wsl": wsl,
                    "places": places,
                },
            )
        if parts == ["api", "rules"]:
            return _json(200, {r["id"]: r for r in rules_data() if isinstance(r, dict)})
        if parts == ["api", "jobs"]:
            return _json(200, [self.jobs.view(j, full=False) for j in self.jobs.all()])
        if len(parts) >= 3 and parts[:2] == ["api", "jobs"]:
            try:
                job = self.jobs.get(parts[2])
            except KeyError:
                return _error(404, "no such job")
            if len(parts) == 3:
                return _json(200, self.jobs.view(job))
            if parts[3:] == ["assessment"] and job.assessment:
                return _assessment(Path(job.assessment))
            if parts[3:] == ["report"] and job.report and Path(job.report).is_file():
                # Downloaded, never shown here: the report is a page of its own.
                return Response(
                    200,
                    Path(job.report).read_bytes(),
                    "text/html; charset=utf-8",
                    [("Content-Disposition", f'attachment; filename="report-{job.id}.html"')],
                )
        return _error(404, "not found")

    # --- acting ---------------------------------------------------------------------------------

    def _post(self, path: str, body: dict[str, Any]) -> Response:
        parts = path.strip("/").split("/")
        if parts == ["api", "jobs"]:
            fields = body.get("fields")
            if not isinstance(body.get("kind"), str) or not isinstance(fields, dict):
                return _error(400, "send a kind and fields")
            try:
                job = self.jobs.start(body["kind"], fields)
            except JobError as exc:
                return _error(400, str(exc))
            return _json(201, self.jobs.view(job))
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
            try:
                return _json(200, self.jobs.view(self.jobs.cancel(parts[2])))
            except KeyError:
                return _error(404, "no such job")
            except JobError as exc:
                return _error(409, str(exc))
        if parts == ["api", "browse"]:
            where = body.get("path")
            if where is not None and (not isinstance(where, str) or "\0" in where):
                return _error(400, "give a folder path")
            return _browse(to_local(where.strip(), self.jobs.wsl) if where else str(Path.home()))
        if parts == ["api", "assessment"]:
            where = body.get("path")
            if not isinstance(where, str) or not where.strip() or "\0" in where:
                return _error(400, "give the path of an assessment file")
            return _assessment(Path(where.strip()))
        return _error(404, "not found")


def _browse(where: str) -> Response:
    """The names, kinds and sizes in one folder, for the path picker: nothing is opened or read.
    A file's path shows its folder, with the file selected."""
    path = Path(where).expanduser()
    selected = None
    if path.is_file():
        selected, path = path.name, path.parent
    if not path.is_dir():
        return _error(404, f"no folder at {where}")
    entries: list[dict[str, Any]] = []
    try:
        children = sorted(path.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower()))
    except OSError as exc:
        return _error(403, f"cannot list {path}: {exc.strerror or exc}")
    for child in children[:BROWSE_LIMIT]:
        try:
            folder = child.is_dir()
            size = None if folder else child.stat().st_size
        except OSError:
            folder, size = False, None
        entries.append({"name": child.name, "folder": folder, "size": size})
    return _json(
        200,
        {
            "path": str(path),
            "parent": str(path.parent) if path.parent != path else None,
            "entries": entries,
            "more": max(0, len(children) - BROWSE_LIMIT),
            "selected": selected,
        },
    )


def _assessment(path: Path) -> Response:
    """An assessment file, read as data: a JSON object of kind Assessment, nothing else."""
    if path.is_dir():
        found = sorted(path.glob("assessment*.json"))
        if len(found) != 1:
            return _error(400, "the folder holds no single assessment*.json; give the file")
        path = found[0]
    if path.suffix.lower() != ".json" or not path.is_file():
        return _error(404, "no assessment file there")
    if path.stat().st_size > ASSESSMENT_LIMIT:
        return _error(413, "the assessment is larger than the interface will load")
    try:
        data = json.loads(path.read_bytes())
    except (ValueError, OSError) as exc:
        return _error(400, f"not readable as JSON: {exc}")
    if not isinstance(data, dict) or data.get("kind") != "Assessment":
        return _error(400, "that file is not an assessment")
    return _json(200, {"path": str(path), "assessment": data})
