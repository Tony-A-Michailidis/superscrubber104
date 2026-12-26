"""Artifact handlers."""

from superscrubber104.core.interfaces import Handler
from superscrubber104.handlers.executables import ExecutableHandler
from superscrubber104.handlers.generic import GenericHandler


def default_handlers() -> tuple[Handler, ...]:
    """Handlers in dispatch order. Every handler whose ``detect`` matches runs; the generic
    handler goes last and accepts everything."""
    return (
        ExecutableHandler(),
        GenericHandler(),
    )
