"""The interface's listener: the one place in superscrubber104 that opens a socket.

It listens on the loopback interface only; any other address is refused before a socket is
made. All the work is in ``app.App``; this file only moves bytes.
"""

import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import click

from superscrubber104 import __version__
from superscrubber104_ui.app import BODY_LIMIT, App, Request
from superscrubber104_ui.jobs import Jobs

LOOPBACK = ("127.0.0.1", "::1")


class NotLoopback(ValueError):
    pass


def check_host(host: str) -> str:
    """The address to bind; only the loopback interface is accepted."""
    if host not in LOOPBACK:
        raise NotLoopback(f"{host} is not a loopback address; the interface is local only")
    return host


def body_length(header: str | None) -> int | None:
    """The body length a request declares, or None if it is not one this server will read: not
    a whole number, negative (which would read until the client hung up), or over the limit."""
    try:
        length = int(header or 0)
    except ValueError:
        return None
    return length if 0 <= length <= BODY_LIMIT else None


def _handler(app: App) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"superscrubber104-ui/{__version__}"
        sys_version = ""

        def _serve(self) -> None:
            length = body_length(self.headers.get("Content-Length"))
            if length is None:
                self.send_error(400, "Content-Length must be a whole number up to the limit")
                return
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            response = app.handle(Request(self.command, self.path, headers, body))
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(len(response.body)))
            for name, value in response.headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(response.body)

        do_GET = _serve
        do_POST = _serve

        def log_message(self, format: str, *args: object) -> None:
            sys.stderr.write(
                f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}\n"
            )

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True


@click.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Loopback address to bind.")
@click.option("--port", default=8765, show_default=True, type=click.IntRange(1, 65535))
@click.option(
    "--state",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path.home() / ".superscrubber104-ui",
    show_default=True,
    help="Where jobs and their evidence are kept.",
)
@click.option("--open", "open_browser", is_flag=True, help="Open the page in the browser.")
@click.version_option(__version__, prog_name="superscrubber104-ui")
def main(host: str, port: int, state: Path, open_browser: bool) -> None:
    """Serve the superscrubber104 interface on this machine only."""
    try:
        check_host(host)
    except NotLoopback as exc:
        raise click.UsageError(str(exc)) from exc
    token = secrets.token_urlsafe(32)
    app = App(Jobs(state), token, port)
    server = _Server((host, port), _handler(app))
    shown = f"[{host}]" if ":" in host else host
    url = f"http://{shown}:{port}/#token={token}"
    click.echo("superscrubber104 interface, for this machine only. Open:")
    click.echo(f"  {url}")
    click.echo("The token in the address is this session's key; do not share it. Ctrl+C stops.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        click.echo("stopped")
    finally:
        server.server_close()
