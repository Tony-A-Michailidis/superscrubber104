"""Reports: one report model, rendered as Markdown or JSON.

``superscrubber104 report`` reads a bundle (the packing side's assessment), the output directory of
``superscrubber104 verify`` (this side's own assessment, analysis and receipt), or a bare
assessment file.
"""

import json

from superscrubber104.core.controls import ControlCatalog
from superscrubber104.core.errors import ConfigError
from superscrubber104.core.serde import to_data
from superscrubber104.report.markdown import render_markdown
from superscrubber104.report.model import Report, Source, build_report, load_source

FORMATS = ("md", "json")

__all__ = ["FORMATS", "Report", "Source", "build_report", "load_source", "render"]


def render(source: Source, fmt: str, catalog: ControlCatalog | None = None) -> str:
    report = build_report(source, catalog)
    if fmt == "md":
        return render_markdown(report)
    if fmt == "json":
        return json.dumps(to_data(report), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    raise ConfigError(f"unknown report format {fmt!r}; choose from {', '.join(FORMATS)}")
