"""A local web interface over the superscrubber104 command line (docs/design/36-front-end.md).

Every action is a run of the ``superscrubber104`` command as a child process; the interface shows
that command's own output, progress events and evidence files, and adds no decision of its own.
Only ``serve.py`` opens a socket, bound to the loopback interface.
"""
