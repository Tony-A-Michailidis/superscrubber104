"""Container images: ``docker save`` archives and OCI image layouts, as a tar or a directory.

The image structure is read from its own documents (``manifest.json``, ``index.json``, image
manifests and configs), never by running a container engine:

* **Integrity.** OCI blobs are named by the sha256 of their content and descriptors carry sizes;
  legacy ``docker save`` layers are recorded by digest in the config. Every one is checked. A
  difference is a hash mismatch, which is final.
* **Completeness.** Every config, manifest and layer referenced must be in the archive. A
  multi-platform index may be delivered for some of its platforms only, as ``docker save`` with
  the containerd store writes it: the platforms present are checked in full and the others are
  recorded as not delivered.
* **Configuration.** The image's user (root by default), and literal credentials in ``ENV``.
* **Signatures.** Cosign signatures kept beside the images (``sha256-<digest>.sig``) are verified
  offline against ``trust.upstream`` keys with scope ``container.image``: a key, a certificate
  chain, or keyless Sigstore. The signed digest names an image manifest or an image index; an
  index vouches for the manifests it lists. Attestations are recorded as not assessed.

The layers themselves are tar archives, so the ordinary archive walk opens them and every file
inside goes through the other handlers: models, packages, agent configurations and OS package
databases in an image are inspected like any others. Compressed image archives (``.tar.gz``) are
walked that way too, but their image-level checks are not run.
"""

import hashlib
import json
import re
import tarfile
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import IO, Any, Protocol

from superscrubber104 import __version__
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import (
    ArtifactRef,
    Result,
    Subject,
    ToolRef,
    TrustLevel,
    UnitKind,
    Verification,
)
from superscrubber104.formats.cosign import parse_layer
from superscrubber104.formats.sigstore import BundleError, Outcome
from superscrubber104.handlers.ai.signature import verify_bundle
from superscrubber104.handlers.common import is_literal_secret, make_claim, name_of

TOOL = ToolRef("superscrubber104.containers", __version__)
SCOPE = "container.image"  # what a trust.upstream key must name to vouch for image signatures
_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
_JSON_LIMIT = 16 << 20
_INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
_IMAGE_CONFIGS = frozenset(
    {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
)
# Hauler's ``kind`` annotation, on signatures, attestations and SBOMs it keeps beside images.
_HAULER_KINDS = {
    "dev.hauler/sigs": "signature",
    "dev.hauler/atts": "attestation",
    "dev.hauler/sboms": "sbom",
    "dev.hauler/referrers": "referrer",
}
# Layer media types that are not a filesystem: signatures, attestations, SBOMs, charts, files.
_NOT_FILESYSTEM = (
    "cosign.simplesigning",
    "dev.sigstore.bundle",
    "dsse.envelope",
    "in-toto",
    "spdx",
    "cyclonedx",
    "helm.chart",
    "application/vnd.content.hauler.file",
)
_DOCUMENT_LIMIT = 4 << 20  # a JSON blob a memory store keeps (index, manifest, config)
_DOCUMENTS_TOTAL = 64 << 20
# Hauler's default haul names; such a tar is read by the Hauler handler, not as an image archive.
HAUL_NAME = re.compile(r"^haul[^/]*\.tar(?:\.zst|\.gz)?$", re.IGNORECASE)


class _Store(Protocol):
    def exists(self, path: str) -> bool: ...

    def size(self, path: str) -> int | None: ...

    def sha256(self, path: str) -> str | None: ...

    def json(self, path: str) -> Any: ...

    def data(self, path: str) -> bytes:
        """A small document's bytes (at most a JSON document's limit)."""
        ...

    def blobs(self) -> Iterator[str]:
        """Blobs to check even when nothing references them."""
        ...


class MemoryStore:
    """An OCI layout already read in one streaming pass by another handler (a Zarf package).

    ``digests`` and ``sizes`` cover every file; ``documents`` holds the small JSON ones (index,
    manifests, configs). Paths are relative to the layout's root.
    """

    def __init__(
        self,
        digests: dict[str, str] | None = None,
        sizes: dict[str, int] | None = None,
        documents: dict[str, bytes] | None = None,
    ) -> None:
        self.digests = digests if digests is not None else {}
        self.sizes = sizes if sizes is not None else {}
        self.documents = documents if documents is not None else {}
        self.conflicts: dict[str, list[str]] = {}  # path -> sha256 of later, different copies
        self._left = _DOCUMENTS_TOTAL - sum(len(d) for d in self.documents.values())

    def add(self, path: str, stream: IO[bytes]) -> None:
        """Hash a file as it streams past, keeping it if it is a small JSON document. The first
        copy of a path is the one checked; a later copy with other content is recorded in
        ``conflicts`` (the archive walk inspects every copy)."""
        digest, size, kept = hashlib.sha256(), 0, bytearray()
        limit = min(_DOCUMENT_LIMIT, self._left)
        while block := stream.read(1 << 20):
            if size == 0 and block.lstrip()[:1] != b"{":
                limit = 0
            digest.update(block)
            size += len(block)
            if size <= limit:
                kept += block
        if path in self.digests:
            if self.digests[path] != digest.hexdigest():
                self.conflicts.setdefault(path, []).append(digest.hexdigest())
            return
        self.digests[path], self.sizes[path] = digest.hexdigest(), size
        if 0 < size <= limit:
            self.documents[path] = bytes(kept)
            self._left -= size

    def exists(self, path: str) -> bool:
        return path in self.digests

    def size(self, path: str) -> int | None:
        return self.sizes.get(path)

    def sha256(self, path: str) -> str | None:
        return self.digests.get(path)

    def data(self, path: str) -> bytes:
        if path not in self.documents:
            raise ValueError(f"{path} is missing or was too large to read")
        return self.documents[path]

    def json(self, path: str) -> Any:
        return json.loads(self.data(path))

    def blobs(self) -> Iterator[str]:
        return (p for p in sorted(self.digests) if p.startswith("blobs/sha256/"))


class _TarStore:
    """An image archive read in place. Members are hashed only when asked."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.tar = tarfile.open(fileobj=stream, mode="r:")  # noqa: SIM115 - closed by the caller
        self.members = {m.name.removeprefix("./"): m for m in self.tar.getmembers() if m.isfile()}
        self._hashes: dict[str, str] = {}

    def exists(self, path: str) -> bool:
        return path in self.members

    def size(self, path: str) -> int | None:
        member = self.members.get(path)
        return member.size if member else None

    def _open(self, path: str) -> IO[bytes]:
        handle = self.tar.extractfile(self.members[path])
        if handle is None:
            raise ValueError(f"{path} has no content")
        return handle

    def sha256(self, path: str) -> str | None:
        if path not in self.members:
            return None
        if path not in self._hashes:
            digest = hashlib.sha256()
            with self._open(path) as handle:
                while block := handle.read(1 << 20):
                    digest.update(block)
            self._hashes[path] = digest.hexdigest()
        return self._hashes[path]

    def data(self, path: str) -> bytes:
        if path not in self.members or self.members[path].size > _JSON_LIMIT:
            raise ValueError(f"{path} is missing or too large")
        with self._open(path) as handle:
            return handle.read()

    def json(self, path: str) -> Any:
        return json.loads(self.data(path))

    def blobs(self) -> Iterator[str]:
        return (p for p in self.members if p.startswith("blobs/sha256/"))


class _DirStore:
    """An OCI layout directory, read through the delivery (its files are already hashed)."""

    def __init__(self, index: ArtifactView) -> None:
        self.index = index

    def exists(self, path: str) -> bool:
        return self.index.resolve(path) is not None

    def size(self, path: str) -> int | None:
        view = self.index.resolve(path)
        return view.size if view else None

    def sha256(self, path: str) -> str | None:
        view = self.index.resolve(path)
        return view.sha256 if view else None

    def data(self, path: str) -> bytes:
        view = self.index.resolve(path)
        if view is None or view.size > _JSON_LIMIT:
            raise ValueError(f"{path} is missing or too large")
        with view.open() as stream:
            return stream.read(_JSON_LIMIT + 1)

    def json(self, path: str) -> Any:
        return json.loads(self.data(path))

    def blobs(self) -> Iterator[str]:
        return iter(())  # blobs are checked as they are referenced


@dataclass
class _Image:
    name: str | None
    manifest_digest: str | None
    config_path: str
    layers: list[tuple[str, int | None]]  # (path, size declared by the descriptor)
    config: dict[str, Any] = field(default_factory=dict)
    config_digest: str | None = None  # the image ID: sha256 of the config
    # image, or what else an OCI layout holds: helm-chart, file, signature, attestation, sbom...
    kind: str = "image"
    title: str | None = None  # a file's name, from its layer's annotations
    # a cosign signature's simple-signing layers: (blob path, the layer's annotations)
    signatures: list[tuple[str, dict[str, Any]]] = field(default_factory=list)


def _d(value: object) -> dict[str, Any]:
    """A JSON object, or an empty one: documents from the delivery may have any shape."""
    return value if isinstance(value, dict) else {}


def _l(value: object) -> list[Any]:
    """A JSON array, or an empty one."""
    return value if isinstance(value, list) else []


def _artifact_kind(annotations: dict[str, Any], document: Any) -> str:
    """What an OCI manifest holds. Only images get image checks (user, environment, start).

    Decided by content first: an image config with any filesystem layer is an image, whatever
    its annotations and tag say. Nothing authenticates a Hauler ``kind`` annotation or a ``.sig``
    tag, so they may only name manifests whose layers are all of a known non-filesystem type;
    otherwise a real image could be labelled a signature and skip its image checks.
    """
    if not isinstance(document, dict):
        return "artifact"
    config = document.get("config")
    config_media = str((config.get("mediaType") if isinstance(config, dict) else None) or "")
    layer_media = [
        str(layer.get("mediaType") or "")
        for layer in _l(document.get("layers"))
        if isinstance(layer, dict)
    ]
    if (not config_media or config_media in _IMAGE_CONFIGS) and any(
        not any(marker in m for marker in _NOT_FILESYSTEM) for m in layer_media
    ):
        return "image"
    if annotations.get("kind") in _HAULER_KINDS:
        return _HAULER_KINDS[annotations["kind"]]
    media = config_media or str(document.get("artifactType") or "")
    layers = layer_media
    reference = str(annotations.get("org.opencontainers.image.ref.name") or "")
    if "helm" in media or any("helm.chart" in m for m in layers):
        return "helm-chart"
    if any(m.startswith("application/vnd.content.hauler.file") for m in layers):
        return "file"
    if (
        any("cosign.simplesigning" in m or "dev.sigstore.bundle" in m for m in layers)
        or "dev.sigstore.bundle" in str(document.get("artifactType") or "")
        or reference.endswith(".sig")
    ):
        return "signature"
    if any("dsse.envelope" in m or "in-toto" in m for m in layers) or reference.endswith(".att"):
        return "attestation"
    if any("spdx" in m or "cyclonedx" in m for m in layers) or reference.endswith(".sbom"):
        return "sbom"
    if not media or media in _IMAGE_CONFIGS:
        return "image"
    return "artifact"


def _title(document: Any) -> str | None:
    for layer in _l(document.get("layers")) if isinstance(document, dict) else []:
        annotations = layer.get("annotations") if isinstance(layer, dict) else None
        if isinstance(annotations, dict) and annotations.get("org.opencontainers.image.title"):
            return str(annotations["org.opencontainers.image.title"])[:300]
    return None


def _signature_layers(document: Any) -> list[tuple[str, dict[str, Any]]]:
    """A cosign signature manifest's simple-signing layers, each one signature."""
    found = []
    for layer in _l(document.get("layers")) if isinstance(document, dict) else []:
        if isinstance(layer, dict) and "cosign.simplesigning" in str(layer.get("mediaType")):
            path = _blob(str(layer.get("digest", ""))) or f"<invalid digest {layer.get('digest')}>"
            found.append((path, _d(layer.get("annotations"))))
    return found


def _sigstore_bundle(store: _Store, manifest: _Image) -> bool:
    """Whether a signature manifest holds a Sigstore bundle (an OCI referrer) instead."""
    path = _blob(str(manifest.manifest_digest))
    try:
        document = store.json(path) if path else None
    except (ValueError, OSError, KeyError, tarfile.TarError, RecursionError):
        return False
    if not isinstance(document, dict):
        return False
    media = [str(document.get("artifactType") or "")]
    media += [str(_d(layer).get("mediaType") or "") for layer in _l(document.get("layers"))]
    return any("dev.sigstore.bundle" in m for m in media)


def _platform(descriptor: dict[str, Any]) -> str:
    """``os/architecture[/variant]`` of an index entry, or what else it is."""
    annotations = descriptor.get("annotations")
    if isinstance(annotations, dict) and annotations.get("vnd.docker.reference.type"):
        return str(annotations["vnd.docker.reference.type"])[:100]
    platform = descriptor.get("platform")
    if isinstance(platform, dict) and platform.get("architecture"):
        parts = [platform.get("os"), platform.get("architecture"), platform.get("variant")]
        return "/".join(str(p) for p in parts if p)[:100]
    return str(descriptor.get("digest", "unknown"))[:100]


def _blob(digest: str) -> str | None:
    match = _DIGEST.match(digest)
    return f"blobs/sha256/{match[1]}" if match else None


class _Reader:
    def __init__(self, store: _Store, ctx: Context, view: ArtifactView) -> None:
        self.store = store
        self.ctx = ctx
        self.view = view
        self.missing: list[str] = []
        self.mismatched: list[dict[str, object]] = []
        self.checked: set[str] = set()
        self.not_delivered: list[str] = []
        self.indexes: dict[str, set[str]] = {}  # image index digest -> the manifests it lists

    def need(self, path: str | None, what: str) -> bool:
        if path is None or not self.store.exists(path):
            self.missing.append(f"{what}: {path}")
            return False
        return True

    def verify(self, path: str, size: int | None = None, expected: str | None = None) -> None:
        """A blob's content must hash to its name (or to ``expected``) and match its size."""
        if path in self.checked:
            return
        self.checked.add(path)
        actual = self.store.sha256(path)
        want = expected or (path.rsplit("/", 1)[-1] if path.startswith("blobs/sha256/") else None)
        actual_size = self.store.size(path)
        if (want and actual != want) or (size is not None and actual_size != size):
            self.mismatched.append(
                {
                    "blob": path,
                    "expected": want,
                    "actual": actual,
                    "expectedSize": size,
                    "actualSize": actual_size,
                }
            )

    def images(self) -> list[_Image]:
        images: list[_Image] = []
        if self.store.exists("index.json"):
            images = self._oci(self.store.json("index.json"), depth=0)
        if self.store.exists("manifest.json"):
            docker = self._docker(self.store.json("manifest.json"))
            if images:  # docker save 25+ writes both; take the tags from manifest.json
                tags = {i.config_path: i.name for i in docker}
                for image in images:
                    image.name = image.name or tags.get(image.config_path)
            else:
                images = docker
        for image in images:
            if self.need(image.config_path, "config"):
                self.verify(image.config_path)
                config_sha = self.store.sha256(image.config_path)
                image.config_digest = f"sha256:{config_sha}" if config_sha else None
                if image.kind == "image":  # other artifacts' configs need not be JSON
                    config = self.store.json(image.config_path)
                    image.config = config if isinstance(config, dict) else {}
            diff_ids = _l(_d(image.config.get("rootfs")).get("diff_ids"))
            for index, (path, size) in enumerate(image.layers):
                if not self.need(path, "layer"):
                    continue
                if path.startswith("blobs/sha256/"):
                    self.verify(path, size)
                elif index < len(diff_ids) and isinstance(diff_ids[index], str):
                    # legacy docker save: an uncompressed layer.tar, recorded by its diff_id
                    match = _DIGEST.match(diff_ids[index])
                    self.verify(path, expected=match[1] if match else None)
        return images

    def _oci(self, index: Any, depth: int) -> list[_Image]:
        images: list[_Image] = []
        absent: list[tuple[dict[str, Any], str | None]] = []
        for descriptor in _l(index.get("manifests")) if isinstance(index, dict) else []:
            if not isinstance(descriptor, dict):
                continue
            path = _blob(str(descriptor.get("digest", "")))
            if path is None or not self.store.exists(path):
                absent.append((descriptor, path))
                continue
            self.verify(
                path, descriptor.get("size") if type(descriptor.get("size")) is int else None
            )
            document = self.store.json(path)
            if descriptor.get("mediaType") in _INDEX_TYPES or (
                isinstance(document, dict) and "manifests" in document
            ):
                if depth < 2:
                    self.indexes[str(descriptor.get("digest"))] = {
                        str(d.get("digest"))
                        for d in _l(_d(document).get("manifests"))
                        if isinstance(d, dict)
                    }
                    images += self._oci(document, depth + 1)
                continue
            annotations = _d(descriptor.get("annotations"))
            named = annotations.get("io.containerd.image.name") or annotations.get(
                "org.opencontainers.image.ref.name"
            )
            name = str(named)[:300] if named else None
            config = _d(document.get("config")) if isinstance(document, dict) else {}
            layers = [
                (
                    _blob(str(layer.get("digest", "")))
                    or f"<invalid digest {layer.get('digest')}>",
                    layer.get("size") if type(layer.get("size")) is int else None,
                )
                for layer in (_l(document.get("layers")) if isinstance(document, dict) else [])
                if isinstance(layer, dict)
            ]
            config_path = _blob(str(config.get("digest", ""))) or "<missing config digest>"
            kind = _artifact_kind(annotations, document)
            images.append(
                _Image(
                    name,
                    str(descriptor.get("digest")),
                    config_path,
                    layers,
                    kind=kind,
                    title=_title(document) if kind == "file" else None,
                    signatures=_signature_layers(document) if kind == "signature" else [],
                )
            )
        if absent and depth > 0 and any(i.kind == "image" for i in images):
            # A multi-platform index saved for some of its platforms (docker save with the
            # containerd store keeps the whole index but only the local platform's blobs). What
            # is here is checked in full; the rest is recorded as not delivered.
            self.not_delivered += [_platform(d) for d, _ in absent]
        else:
            self.missing += [f"manifest: {path}" for _, path in absent]
        return images

    def _docker(self, manifest: Any) -> list[_Image]:
        images = []
        for entry in manifest if isinstance(manifest, list) else []:
            if not isinstance(entry, dict):
                continue
            tags = [t for t in _l(entry.get("RepoTags")) if isinstance(t, str)]
            layers: list[tuple[str, int | None]] = [
                (str(layer), None) for layer in _l(entry.get("Layers"))
            ]
            images.append(_Image(tags[0] if tags else None, None, str(entry.get("Config")), layers))
        return images


# Environment values that are recorded (names of everything else only): offline and telemetry
# switches, and the CUDA stack a base image declares. None of them is a secret.
RECORDED_ENV = frozenset(
    {
        "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_DATASETS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY",
        "DO_NOT_TRACK", "ANONYMIZED_TELEMETRY", "GRADIO_ANALYTICS_ENABLED",
        "STREAMLIT_BROWSER_GATHER_USAGE_STATS", "VLLM_NO_USAGE_STATS", "WANDB_MODE",
        "TIKTOKEN_CACHE_DIR", "NLTK_DATA", "HF_HOME", "CUDA_VERSION", "NVIDIA_REQUIRE_CUDA",
        "NV_CUDNN_VERSION", "CUDNN_VERSION", "NCCL_VERSION", "NV_LIBNCCL_PACKAGE_VERSION",
        "TENSORRT_VERSION", "TRT_VERSION", "PYTORCH_VERSION", "NVIDIA_VISIBLE_DEVICES",
        "ROCM_VERSION", "OLLAMA_VERSION",
    }
)  # fmt: skip
_START_DOWNLOAD = re.compile(
    r"\bollama\s+pull\b|\b(?:pip3?|uv\s+pip|npm|apt-get|apk|dnf|yum)\s+(?:install|add|ci)\b"
    r"|\b(?:wget|curl)\s+\S*https?://|\bgit\s+clone\b|\bhuggingface-cli\s+download\b"
)


def _summary(image: _Image) -> dict[str, object]:
    config = _d(image.config.get("config"))
    env = [e for e in _l(config.get("Env")) if isinstance(e, str)]
    settings = {
        key: value for key, _, value in (e.partition("=") for e in env) if key in RECORDED_ENV
    }
    return {
        "name": image.name,
        "manifestDigest": image.manifest_digest,
        "configDigest": image.config_digest,
        "os": image.config.get("os"),
        "architecture": image.config.get("architecture"),
        "created": image.config.get("created"),
        "user": config.get("User") or "",
        "entrypoint": config.get("Entrypoint"),
        "cmd": config.get("Cmd"),
        "workingDir": config.get("WorkingDir"),
        "exposedPorts": sorted(str(port) for port in _d(config.get("ExposedPorts"))),
        "env": sorted(e.split("=", 1)[0] for e in env),
        "settings": settings,
        "labels": dict(list(_d(config.get("Labels")).items())[:50]),
        "layers": len(image.layers),
        "history": len(_l(image.config.get("history"))),
    }


def _check_config(image: _Image, ctx: Context, view: ArtifactView) -> None:
    config = _d(image.config.get("config"))
    locator = f"image {image.name or image.config_path}"
    subject = Subject.of_artifact(view.ref, locator=locator)
    user = str(config.get("User") or "").strip()
    if user in ("", "root", "0") or user.startswith(("root:", "0:")):
        ctx.recorder.fail(
            "container.user.root",
            subject,
            tool=TOOL,
            detail={"user": user or "(not set)"},
            attributes={"image": image.name or ""},
        )
    else:
        ctx.recorder.passed("container.user.root")
    literal = [
        e.split("=", 1)[0]
        for e in _l(config.get("Env"))
        if isinstance(e, str) and "=" in e and is_literal_secret(*e.split("=", 1))
    ]
    if literal:
        ctx.recorder.fail(
            "container.env.credential",
            subject,
            tool=TOOL,
            detail={"variables": literal, "note": "values are not recorded"},
        )
    else:
        ctx.recorder.passed("container.env.credential")
    start = [
        str(p)
        for key in ("Entrypoint", "Cmd")
        for p in ([config[key]] if isinstance(config.get(key), str) else _l(config.get(key)))
    ]
    command = " ".join(start)
    if _START_DOWNLOAD.search(command):
        ctx.recorder.fail(
            "offline.download.runtime",
            subject,
            tool=TOOL,
            detail={
                "what": "the image downloads or installs when it starts",
                "evidence": command[:300],
            },
            attributes={"impact": "will-break", "what": "download at container start"},
            discriminator="start",
        )


def report_conflicts(
    ctx: Context,
    subject: Subject,
    first: Mapping[str, str],
    later: Mapping[str, Sequence[str]],
    tool: ToolRef,
) -> bool:
    """Record ``package.member.conflicting-copies`` for paths held twice with other content.

    ``first`` maps each path to the sha256 of its first copy, ``later`` to those of later copies
    that differ. Returns whether there was a conflict, in which case nothing in the package may
    be trusted.
    """
    files = [
        {"file": path, "copies": [first.get(path), *shas][:10]}
        for path, shas in sorted(later.items())
        if shas
    ]
    if files:
        ctx.recorder.fail(
            "package.member.conflicting-copies",
            subject,
            tool=tool,
            detail={"files": files[:50], "count": len(files)},
        )
    else:
        ctx.recorder.passed("package.member.conflicting-copies")
    return bool(files)


def inspect_store(
    store: _Store,
    ctx: Context,
    view: ArtifactView,
    kind: str,
    root: ArtifactRef | None = None,
) -> Inspection:
    """Check the images in ``store`` and claim them, as ``view``, for the unit rooted at ``root``
    (by default the archive itself, or the directory holding a layout)."""
    reader = _Reader(store, ctx, view)
    images = reader.images()
    if not images and not reader.missing:
        return Inspection(kind="unclassified")
    for blob in store.blobs():  # unreferenced blobs must still hash to their names
        reader.verify(blob)
    subject = Subject.of_artifact(view.ref)
    if reader.missing:
        ctx.recorder.fail(
            "container.image.incomplete",
            subject,
            tool=TOOL,
            detail={"missing": reader.missing[:50]},
        )
    else:
        ctx.recorder.passed("container.image.incomplete")
    if reader.mismatched:
        ctx.recorder.fail(
            "container.layer.digest-mismatch",
            subject,
            tool=TOOL,
            detail={"blobs": reader.mismatched[:50]},
        )
    else:
        ctx.recorder.passed("container.layer.digest-mismatch", max(len(reader.checked), 1))
    for image in images:
        if image.config and image.kind == "image":
            _check_config(image, ctx, view)
    summaries = [_summary(image) for image in images if image.kind == "image"]
    others = [
        {
            "name": image.name,
            "kind": image.kind,
            "manifestDigest": image.manifest_digest,
            **({"title": image.title} if image.title else {}),
        }
        for image in images
        if image.kind != "image"
    ]
    verifications: dict[ArtifactRef, tuple[Verification, ...]] = {}
    if any(i.kind == "signature" for i in images):
        covered, records = _verify_signatures(store, reader, images, ctx, subject)
        metadata_signatures: list[dict[str, object]] | None = records
        for image, summary in zip([i for i in images if i.kind == "image"], summaries, strict=True):
            outcome = covered.get(str(image.manifest_digest))
            summary["cosign"] = (
                {"status": "verified", "signer": outcome.signer, "anchor": outcome.anchor}
                if outcome
                else {"status": "not signed by a verified signature"}
            )
        # The layout as a whole earns the signature only when every image in it is covered and
        # it holds nothing else a signature would have to vouch for (attestations and the
        # signatures themselves are about the images, not content that runs).
        content = [i for i in images if i.kind not in ("signature", "attestation")]
        outcomes = [covered.get(str(i.manifest_digest)) for i in content]
        pairs = zip(content, outcomes, strict=True)
        if content and all(o is not None and i.kind == "image" for i, o in pairs):
            first = next(o for o in outcomes if o is not None)
            verifications[view.ref] = (
                Verification(
                    "cosign",
                    TrustLevel.SIGNATURE,
                    Result.PASS,
                    first.signer,
                    first.anchor,
                    {"images": len(content)},
                ),
            )
    else:
        metadata_signatures = None
    attestations = [o for o in others if o["kind"] == "attestation"]
    if attestations:  # carried, never dropped, and never taken as verified
        ctx.recorder.not_assessed(
            ("upstream.signature.invalid", "upstream.signature.untrusted"),
            subject,
            tool=TOOL,
            reason=f"the layout carries {len(attestations)} cosign attestations; superscrubber104 "
            "does not verify cosign attestations yet (Hauler verifies them when it saves and "
            "loads a haul)",
        )
    if root is None and isinstance(store, _TarStore):
        root = view.ref
    claims = tuple(
        make_claim(view, UnitKind.CONTAINER_IMAGE, "image", {"image": s}, root=root)
        for s in summaries
    )
    metadata: dict[str, object] = {"images": summaries, "blobsChecked": len(reader.checked)}
    if others:
        metadata["artifacts"] = others
    if metadata_signatures is not None:
        metadata["signatures"] = metadata_signatures
    if reader.not_delivered:
        counts = Counter(reader.not_delivered)
        metadata["notDelivered"] = {key: counts[key] for key in sorted(counts)}
    return Inspection(
        kind=kind, metadata={"container": metadata}, claims=claims, verifications=verifications
    )


def _verify_signatures(
    store: _Store, reader: _Reader, images: list[_Image], ctx: Context, subject: Subject
) -> tuple[dict[str, Outcome], list[dict[str, object]]]:
    """Verify every cosign signature in the layout against the policy's ``container.image``
    pins. Returns the verified outcome for each image manifest a signature covers (directly, or
    through an image index it signs) and a record of every signature."""
    records: list[dict[str, object]] = []
    signed: dict[str, Outcome] = {}
    for manifest in (i for i in images if i.kind == "signature"):
        layers = manifest.signatures or [("", {})]
        for path, annotations in layers:
            record: dict[str, object] = {"manifest": manifest.manifest_digest}
            if not path and _sigstore_bundle(store, manifest):
                # Newer cosign keeps a Sigstore bundle as an OCI referrer of the image instead.
                record.update({"status": "not-assessed", "form": "sigstore-bundle referrer"})
                records.append(record)
                continue
            if not path:
                outcome = Outcome(
                    "unverifiable",
                    "unknown",
                    reasons=["no simple-signing layer: not a cosign signature this tool reads"],
                )
            else:
                record["layer"] = path
                try:
                    parsed = parse_layer(annotations, store.data(path))
                except BundleError as exc:
                    outcome = Outcome("unverifiable", "unknown", reasons=[str(exc)[:300]])
                except (ValueError, OSError, tarfile.TarError) as exc:
                    reason = f"the payload could not be read: {exc}"[:300]
                    outcome = Outcome("unverifiable", "unknown", reasons=[reason])
                else:
                    outcome = verify_bundle(parsed.bundle, ctx, SCOPE, "container images")
                    record["signs"] = parsed.digest
                    if parsed.reference:
                        record["reference"] = parsed.reference
                    if outcome.status == "verified":
                        signed.setdefault(parsed.digest, outcome)
            record.update(
                {
                    "method": outcome.method,
                    "status": outcome.status,
                    "signer": outcome.signer,
                    "anchor": outcome.anchor,
                    "reasons": list(outcome.reasons),
                }
            )
            records.append(record)
    # A signed image index vouches for the manifests it lists (each one hash-checked).
    covered = dict(signed)
    for _ in range(3):
        for index, listed in reader.indexes.items():
            if index in covered:
                for digest in listed:
                    covered.setdefault(digest, covered[index])
    present = {str(i.manifest_digest) for i in images} | set(reader.indexes)
    for record in records:
        if "signs" in record:
            record["signedPresent"] = record["signs"] in present
    recorder = ctx.recorder
    unread = [r for r in records if r["status"] == "not-assessed"]
    if unread:
        recorder.not_assessed(
            ("upstream.signature.invalid", "upstream.signature.untrusted"),
            subject,
            tool=TOOL,
            reason=f"the layout carries {len(unread)} signatures as Sigstore bundles stored as OCI "
            "referrers; superscrubber104 verifies cosign's simple-signing signatures, not that "
            "form yet",
        )
        records = [r for r in records if r["status"] != "not-assessed"]
        if not records:
            return covered, unread
    invalid = [r for r in records if r["status"] == "invalid"]
    doubtful = [r for r in records if r["status"] in ("untrusted", "unverifiable")]
    if invalid:
        recorder.fail(
            "upstream.signature.invalid",
            subject,
            tool=TOOL,
            detail={"signatures": invalid[:50], "count": len(invalid)},
        )
    else:
        recorder.passed("upstream.signature.invalid", len(records))
    if doubtful:
        recorder.fail(
            "upstream.signature.untrusted",
            subject,
            tool=TOOL,
            detail={"signatures": doubtful[:50], "count": len(doubtful)},
            attributes={"status": str(doubtful[0]["status"]), "method": str(doubtful[0]["method"])},
        )
    elif signed:
        recorder.passed("upstream.signature.untrusted", len(records))
    return covered, [*records, *unread]


_BLOB_PATH = re.compile(r"(?:^|/)blobs/sha256/[0-9a-f]{64}$")


def _layout_part(view: ArtifactView) -> bool:
    """The oci-layout marker, or a content-addressed blob, of an OCI layout directory."""
    if view.ref.member:
        return False
    if name_of(view.ref) == "oci-layout":
        return view.resolve("index.json") is not None
    return bool(_BLOB_PATH.search(view.ref.path)) and view.resolve("../../oci-layout") is not None


class ContainerImageHandler:
    name = "container-image"
    version = "1"
    kinds = frozenset(
        {"container.image.archive", "container.image.oci-layout", "container.image.part"}
    )

    def detect(self, artifact: ArtifactView) -> Detection | None:
        name = name_of(artifact.ref)
        if (
            artifact.head(512)[257:262] == b"ustar"
            and name.lower().endswith(".tar")
            and not HAUL_NAME.match(name)
        ):
            return Detection("container.image.archive", 60)
        if name == "index.json" and artifact.resolve("oci-layout") is not None:
            return Detection("container.image.oci-layout", 90)
        if _layout_part(artifact):
            return Detection("container.image.part", 50)
        return None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        if name_of(artifact.ref) == "index.json":
            return inspect_store(_DirStore(artifact), ctx, artifact, "container.image.oci-layout")
        if _layout_part(artifact):
            # A blob or marker of an OCI layout directory; index.json is where it is checked.
            return Inspection(kind="container.image.part")
        try:
            with artifact.open() as stream:
                store = _TarStore(stream)
                if not (
                    store.exists("manifest.json")
                    or (store.exists("index.json") and store.exists("oci-layout"))
                ):
                    return Inspection(kind="unclassified")
                return inspect_store(store, ctx, artifact, "container.image.archive")
        except (tarfile.TarError, ValueError, KeyError) as exc:
            return Inspection(
                kind="unclassified", metadata={"container": {"unreadable": str(exc)[:200]}}
            )


def image_name(name: str | None) -> tuple[str, str | None]:
    """('registry/repo', 'tag') from 'registry/repo:tag'."""
    if not name:
        return "untagged", None
    repository, _, tag = name.rpartition(":")
    if not repository or "/" in tag:
        return name, None
    return repository, tag
