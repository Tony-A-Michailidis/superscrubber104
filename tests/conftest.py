"""Shared test configuration.

The tool must never make network calls, so the test suite blocks socket creation
outright. A test that needs a socket is a design error, not a test to exempt.

The machine's policy trust file is moved to a path that does not exist, so a real one on the
machine running the tests changes nothing; tests of signed policies write their own.
"""

import socket
from collections.abc import Iterator
from typing import Any, NoReturn

import pytest

from superscrubber104.core import policy_trust


class NetworkAccessError(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def guard(*args: Any, **kwargs: Any) -> NoReturn:
        raise NetworkAccessError("superscrubber104 must not open network connections")

    monkeypatch.setattr(socket, "socket", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setattr(socket, "getaddrinfo", guard)
    yield


@pytest.fixture(autouse=True)
def _no_policy_trust(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    absent = tmp_path_factory.getbasetemp() / "no-policy-trust" / policy_trust.TRUST_NAME
    monkeypatch.setattr(policy_trust, "trust_location", lambda: absent)
