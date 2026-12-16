"""The packages an environment declares, as purls, for its unit's ``declared`` attribute.

The SBOM lists what is delivered; a lockfile or requirements file also names what the high side
will install, from a mirror or not at all. Those names go on the environment unit so that
advisories can be matched against them (``plugins.osv``) even when no distribution crossed. A
requirement with no exact version keeps its name without one; a Python environment also lists the
range it allows (``declaredRanges``), and the match covers the whole range.
"""

from urllib.parse import quote

from superscrubber104.handlers.packages.cargo import cargo_purl
from superscrubber104.handlers.packages.golang import go_purl
from superscrubber104.handlers.packages.node import npm_purl
from superscrubber104.handlers.packages.nuget import nuget_purl
from superscrubber104.handlers.packages.python import canon_name


def declared_purl(ecosystem: str, name: str, version: str | None) -> str | None:
    """The purl for a declared package; None for an ecosystem with no purl type here."""
    if not name:
        return None
    if version:
        if ecosystem == "python":
            return f"pkg:pypi/{canon_name(name)}@{quote(version, safe='')}"
        builders = {"npm": npm_purl, "cargo": cargo_purl, "go": go_purl, "nuget": nuget_purl}
        if ecosystem in builders:
            return builders[ecosystem](name, version)
        if ecosystem == "maven" and ":" in name:
            group, artifact = name.split(":")[:2]
            return f"pkg:maven/{quote(group)}/{quote(artifact)}@{quote(version, safe='')}"
        return None
    bare = declared_purl(ecosystem, name, "0")
    return bare.rsplit("@", 1)[0] if bare else None
