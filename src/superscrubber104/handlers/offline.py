"""Offline readiness: what a delivery will try to fetch, report or call once it runs.

This reads all code and configuration (source, notebooks, scripts, Dockerfiles, Compose and
Kubernetes manifests, ``.env`` and settings files), wherever it is and however large: third-party
code (``site-packages``, ``node_modules``, wheels, image layers) is checked too, its findings
marked ``origin: third-party package``, because a tampered library is where a call home would
hide. Every byte is read, at any size, as a stream: line by line, a line longer than 16 KiB
in pieces that overlap by 8 KiB (minified JavaScript is often one line of megabytes), and the
patterns that may span lines over overlapping windows. Only what needs a file whole (a Python
file's docstrings, VS Code settings) stops at 8 MiB.

Clear-cut cases are findings here: a snapshot download, ``torch.hub``, ``nltk.download``,
``ollama pull``, installs in scripts and Dockerfiles, telemetry switched on, cloud AI hosts and
clients, public DNS and NTP servers, external hosts. What depends on the rest of the delivery is
recorded in the artifact's ``offline`` metadata and decided afterwards by ``check_offline``: a
model id passed to ``from_pretrained`` (is that model in the delivery?), images named by
manifests (are they delivered?), libraries with telemetry or on-demand downloads (is their
offline setting set anywhere?).
"""

import ast
import codecs
import json
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass

from superscrubber104 import __version__
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import UNCLASSIFIED, Severity, Subject, ToolRef
from superscrubber104.handlers.common import (
    PROSE_CONTEXT,
    TEST_CONTEXT,
    TEST_PATH,
    THIRD_PARTY_ORIGIN,
    full_path,
    name_of,
    read_prefix,
    third_party,
)

TOOL = ToolRef("superscrubber104.offline", __version__)
_LIMIT = 8 << 20  # what needs a file whole: docstrings, VS Code settings
_BLOCK = 1 << 20  # read and decoded this much at a time
_SEGMENT = 16384  # a longer line is searched in pieces of this many characters ...
_OVERLAP = 8192  # ... each overlapping the last by this many: a match up to 8 KiB long (the
# longest URL most web servers accept) is found whole, wherever the cut falls
_WINDOW_OVERLAP = 64 << 10  # windows for the patterns that may span lines overlap this much
# A line that is only a comment cannot call or download anything, but what it names is recorded
# all the same, at the rule's severity, with the context PROSE_CONTEXT for the policy to weigh.
_COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--\s|;)")
H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW

_CODE = frozenset(
    [
        ".py",
        ".pyw",
        ".ipynb",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".rb",
        ".go",
        ".java",
        ".kt",
        ".rs",
        ".cs",
        ".r",
    ]
)
_CONFIG = frozenset([".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties"])
_LOCKFILES = frozenset(
    [
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "composer.lock",
        "cargo.lock",
        "go.sum",
        "pylock.toml",
    ]
)
_RULES = (
    "offline.download.runtime",
    "offline.telemetry.enabled",
    "offline.endpoint.cloud-ai",
    "offline.network.public-service",
    "offline.endpoint.external",
)


@dataclass(frozen=True, slots=True)
class _Pattern:
    rule: str
    impact: str
    severity: Severity
    what: str
    regex: re.Pattern[str]
    fix: tuple[tuple[str, str], ...] = ()


def _p(rule: str, impact: str, severity: Severity, what: str, regex: str, *fix: str) -> _Pattern:
    pairs = tuple((f.split("=", 1)[0], f.split("=", 1)[1]) for f in fix)
    return _Pattern(rule, impact, severity, what, re.compile(regex), pairs)


_DL, _TEL, _AI = (
    "offline.download.runtime",
    "offline.telemetry.enabled",
    "offline.endpoint.cloud-ai",
)
_WB, _EG = "will-break", "egress-risk"
_INSTALL = (
    r"\b(?:pip3?|uv\s+pip|conda|mamba|micromamba|npm|yarn|pnpm|apt-get|apt|yum|dnf|apk|gem)"
    r"\s+(?:install|add|i|ci)\b"
)
_FETCH = r"\b(?:wget|curl)\s+[^|;&]*https?://|\bgit\s+clone\b|\bgit\s+lfs\s+pull\b"

# Applied to code, scripts and configuration.
_PATTERNS = (
    _p(_DL, _WB, M, "hub snapshot download", r"\b(?:snapshot_download|hf_hub_download)\s*\("),
    _p(
        _DL,
        _WB,
        M,
        "pipeline without a model downloads a default model",
        r"\bpipeline\s*\(\s*[\"'][\w-]+[\"']\s*\)",
    ),
    _p(
        _DL,
        _WB,
        M,
        "torch.hub download",
        r"\btorch\.hub\.(?:load|load_state_dict_from_url|download_url_to_file)\s*\(|\bload_state_dict_from_url\s*\(",
    ),
    _p(_DL, _WB, M, "NLTK data download", r"\bnltk\.download\s*\("),
    _p(_DL, _WB, M, "spaCy model download", r"\bspacy\.cli\.download\s*\(|\bspacy\s+download\b"),
    _p(_DL, _WB, M, "ollama pull", r"\bollama\s+pull\b|\bollama\.pull\s*\("),
    _p(
        _TEL,
        _EG,
        M,
        "LangSmith tracing switched on",
        r"\b(?:LANGCHAIN_TRACING_V2|LANGSMITH_TRACING)[\"']?\s*[=:,]\s*[\"']?(?i:true|1)\b",
        "LANGCHAIN_TRACING_V2=false",
        "LANGSMITH_TRACING=false",
    ),
    _p(
        _TEL,
        _EG,
        M,
        "Sentry error reporting",
        r"\bsentry_sdk\.init\s*\(|@sentry/(?:node|browser|react)",
    ),
    _p(
        _TEL,
        _EG,
        M,
        "PostHog analytics",
        r"\b(?:from|import)\s+posthog\b|\bposthog-js\b|\bnew PostHog\(",
    ),
    _p(_TEL, _EG, M, "Mixpanel analytics", r"\b(?:from|import)\s+mixpanel\b|\bmixpanel\.init\("),
    _p(_TEL, _EG, M, "Datadog tracing", r"\b(?:from|import)\s+ddtrace\b|\bdd-trace\b"),
    _p(
        _AI,
        _EG,
        H,
        "cloud AI endpoint",
        r"\b(?:api\.openai\.com|[\w-]+\.openai\.azure\.com|api\.anthropic\.com|bedrock-runtime(?:\.[\w-]+)?\.amazonaws\.com"
        r"|[\w-]*aiplatform\.googleapis\.com|generativelanguage\.googleapis\.com|api\.cohere\.(?:ai|com)"
        r"|api\.mistral\.ai|api\.groq\.com|openrouter\.ai|api\.together\.(?:xyz|ai)|api\.fireworks\.ai"
        r"|api\.deepseek\.com|api\.perplexity\.ai|api-inference\.huggingface\.co|router\.huggingface\.co"
        r"|api\.x\.ai|api\.voyageai\.com|api\.jina\.ai)\b",
    ),
    _p(
        "offline.network.public-service",
        "informational",
        L,
        "public DNS or time server",
        r"(?<![\d.])(?:8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|208\.67\.222\.222)(?![\d.])"
        r"|\b(?:[\w-]+\.)?pool\.ntp\.org\b|\btime\.(?:google|windows|apple|cloudflare)\.com\b",
    ),
)
# Applied to shell scripts, entrypoints, notebooks and Makefiles: installing or fetching on run.
_RUNTIME_SHELL = (
    _p(_DL, _WB, M, "installs packages when it runs", _INSTALL),
    _p(_DL, _WB, M, "fetches content when it runs", _FETCH),
)
_DOCKER_RUN = re.compile(r"^\s*RUN\b(?P<cmd>.*)$", re.I)
_DOCKER_FROM = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+(?P<stage>\S+))?", re.I
)
_MANIFEST_IMAGE = re.compile(r"^\s*-?\s*image:\s*[\"']?(?P<image>[^\s\"'#]+)")
_HUB_REF = re.compile(
    r"(?:\.from_pretrained|\bSentenceTransformer|\bCrossEncoder|\bload_dataset)\s*\(\s*"
    r"(?:pretrained_model_name_or_path\s*=\s*|path\s*=\s*)?[\"'](?P<id>[A-Za-z0-9][\w.-]*(?:/[\w.-]+)?)[\"']"
)
_LOCAL_BUILDERS = frozenset(
    [
        "json",
        "csv",
        "parquet",
        "text",
        "imagefolder",
        "audiofolder",
        "videofolder",
        "arrow",
        "webdataset",
        "pandas",
        "sql",
        "generator",
        "xml",
    ]
)
_CLIENT = re.compile(
    r"\b(?P<client>OpenAI|AsyncOpenAI|AzureOpenAI|Anthropic|AsyncAnthropic|ChatOpenAI|ChatAnthropic"
    r"|OpenAIEmbeddings|ChatGoogleGenerativeAI|ChatMistralAI|ChatCohere)\s*\((?P<args>[^)]{0,400})\)"
)
_BASE_URL = re.compile(r"base_url|api_base|openai_api_base|baseURL|anthropic_api_url|endpoint")
_IMPORT = re.compile(
    r"^\s*(?:from|import)\s+(?P<lib>transformers|huggingface_hub|datasets|sentence_transformers"
    r"|diffusers|gradio|streamlit|chromadb|vllm|wandb|tiktoken|nltk|spacy|langchain\w*|llama_index"
    r"|peft|accelerate|timm|open_clip|ultralytics)\b"
    r"|require\(\s*[\"'](?P<js>chromadb|@gradio/client|@xenova/transformers|@huggingface/transformers)[\"']",
    re.M,
)
_SETTING = re.compile(
    r"\b(?P<key>HF_HUB_OFFLINE|TRANSFORMERS_OFFLINE|HF_DATASETS_OFFLINE|HF_HUB_DISABLE_TELEMETRY"
    r"|DO_NOT_TRACK|ANONYMIZED_TELEMETRY|GRADIO_ANALYTICS_ENABLED|STREAMLIT_BROWSER_GATHER_USAGE_STATS"
    r"|VLLM_NO_USAGE_STATS|WANDB_MODE|WANDB_DISABLED|TIKTOKEN_CACHE_DIR|NLTK_DATA|HF_HOME"
    r"|SENTENCE_TRANSFORMERS_HOME|TORCH_HOME|OLLAMA_MODELS)[\"']?\s*[=:,]\s*[\"']?(?P<value>[\w./:\\~$-]*)"
)
_CODE_SETTINGS = (
    (re.compile(r"\banalytics_enabled\s*=\s*False\b"), "GRADIO_ANALYTICS_ENABLED", "False"),
    (re.compile(r"\banonymized_telemetry\s*=\s*False\b"), "ANONYMIZED_TELEMETRY", "False"),
    (
        re.compile(r"\bgatherUsageStats\s*=\s*false\b"),
        "STREAMLIT_BROWSER_GATHER_USAGE_STATS",
        "false",
    ),
    (
        re.compile(r"\bwandb\.init\([^)]*mode\s*=\s*[\"'](?:offline|disabled)"),
        "WANDB_MODE",
        "offline",
    ),
)
# Every host a URL names: domain names, IPv4 addresses and localhost. None is left out; local,
# reserved and documentation hosts and IP addresses are marked, for the reader and the policy.
_URL_HOST = re.compile(
    r"https?://(?P<host>[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d+)?"
)
_IP_ADDRESS = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# Where packages, models, images and code are fetched from. Checked first: a package index under
# a documentation domain (pypi.python.org under python.org) is never labelled documentation, so a
# site rule that accepts documentation hosts cannot accept a download source by accident.
_SOURCE_HOSTS = re.compile(
    r"(^|\.)(pypi\.org|pypi\.python\.org|pythonhosted\.org|registry\.npmjs\.org|npmjs\.org"
    r"|npmjs\.com|yarnpkg\.com|repo\.maven\.apache\.org|repo1\.maven\.org|maven\.org"
    r"|plugins\.gradle\.org|crates\.io|proxy\.golang\.org|sum\.golang\.org|nuget\.org"
    r"|rubygems\.org|anaconda\.org|anaconda\.com|conda-forge\.org|download\.pytorch\.org"
    r"|huggingface\.co|hf\.co|ollama\.com|registry\.ollama\.ai|ghcr\.io|docker\.io|docker\.com"
    r"|quay\.io|gcr\.io|pkg\.dev|ftp\.gnu\.org|archive\.apache\.org|downloads\.apache\.org"
    r"|dlcdn\.apache\.org|fedoraproject\.org|debian\.org|ubuntu\.com|github\.com"
    r"|githubusercontent\.com|gitlab\.com|bitbucket\.org|sourceforge\.net)$"
)
_LOCAL_HOSTS = re.compile(
    r"(^|\.)(localhost|local|internal|lan|intranet|corp|home\.arpa|example\.(com|org|net)|test"
    r"|invalid)$"
)
_DOCUMENTATION_HOSTS = re.compile(
    r"(^|\.)(w3\.org|json-schema\.org|schema\.org|purl\.org|xmlns\.com|openxmlformats\.org"
    r"|spdx\.org|opensource\.org|apache\.org|gnu\.org|mozilla\.org|python\.org|readthedocs\.io)$"
)
_VSCODE_DEFAULTS = (
    ("telemetry.telemetryLevel", "all", "off", "offline.telemetry.enabled", _EG),
    ("update.mode", "default", "none", "offline.update.enabled", _EG),
    ("extensions.autoUpdate", True, False, "offline.update.enabled", _EG),
    ("extensions.autoCheckUpdates", True, False, "offline.update.enabled", _EG),
)


def _role(view: ArtifactView) -> str | None:
    name = name_of(view.ref).lower()
    path = full_path(view.ref).lower()
    if name in _LOCKFILES:
        return None
    if name == "settings.json" and ("/.vscode/" in f"/{path}" or "code/user/" in path):
        return "vscode"
    if name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile"):
        return "dockerfile"
    if name.startswith(("docker-compose", "compose.")) and name.endswith((".yml", ".yaml")):
        return "manifest"
    if name.startswith(("entrypoint", "docker-entrypoint", "start", "run")) and name.endswith(
        ".sh"
    ):
        return "shell"
    if name in ("procfile", "makefile") or name.endswith((".sh", ".bash", ".ps1", ".bat", ".cmd")):
        return "shell"
    if name.endswith(".ipynb"):
        return "notebook"
    extension = name[name.rfind(".") :] if "." in name else ""
    if extension in _CODE:
        return "code"
    if extension in _CONFIG or name.startswith(".env"):
        return "config"
    return None


def _docstrings(text: str) -> set[int]:
    """The lines of a Python file's docstrings: prose, like comments, recorded with that context.

    ``ast.parse`` only parses; nothing is imported or run. A file that does not parse (a
    template, another Python version, a hostile file) keeps every line.
    """
    try:
        # The parser warns about the delivered code (an invalid escape such as "\." in a regex
        # string); those warnings are the delivery's, not the run's, and must not fill its output.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        first = node.body[0] if node.body else None
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
            and first.end_lineno is not None
        ):
            lines.update(range(first.lineno, first.end_lineno + 1))
    return lines


@dataclass(frozen=True)
class _Hit:
    number: int
    line: str
    pattern: _Pattern
    prose: bool  # in a comment or a docstring


def _ref(key: str, value: str, number: int, prose: bool) -> dict[str, object]:
    return {key: value, "line": number, **({"looksLike": PROSE_CONTEXT} if prose else {})}


def _host(host: str, line: int, prose: bool) -> dict[str, object]:
    entry: dict[str, object] = {"host": host, "line": line}
    if _IP_ADDRESS.match(host):
        entry["hostKind"] = "IP address"
    elif _SOURCE_HOSTS.search(host):
        entry["hostKind"] = "package, model or code source"
    elif _LOCAL_HOSTS.search(host):
        entry["hostKind"] = "local or reserved name"
    elif _DOCUMENTATION_HOSTS.search(host):
        entry["hostKind"] = "documentation or standards site"
    if prose:
        entry["looksLike"] = PROSE_CONTEXT
    return entry


def _chunks(view: ArtifactView) -> Iterator[str]:
    """The file as text, a block at a time, decoded as UTF-8 (anything else replaced)."""
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    with view.open() as stream:
        while block := stream.read(_BLOCK):
            if text := decoder.decode(block):
                yield text
    if text := decoder.decode(b"", final=True):
        yield text


def _segments(number: int, line: str, first: bool) -> Iterator[tuple[int, str, bool]]:
    """One line, or a long one in overlapping pieces, each with the line's number and whether it
    is the line's start."""
    if len(line) <= _SEGMENT:
        yield number, line, first
        return
    start = 0
    while True:
        yield number, line[start : start + _SEGMENT], first and start == 0
        if start + _SEGMENT >= len(line):
            return
        start += _SEGMENT - _OVERLAP


def _pieces(chunks: Iterator[str]) -> Iterator[tuple[int, str, bool]]:
    """(line number, text, starts the line) for every line of the streamed text, numbered as
    ``str.splitlines`` numbers them; a line longer than ``_SEGMENT`` in overlapping pieces. Only
    an unfinished line is held between blocks, and only up to two pieces of it."""
    number, first, buffer = 1, True, ""
    for chunk in chunks:
        parts = (buffer + chunk).splitlines(keepends=True)
        buffer = ""
        for index, part in enumerate(parts):
            body = part.splitlines()[0]
            ended = len(body) < len(part)
            if index == len(parts) - 1 and (not ended or part.endswith("\r")):
                buffer = part  # it may go on in the next block ("\r" may be half of "\r\n")
                break
            yield from _segments(number, body, first)
            number, first = number + 1, True
        while len(buffer) > 2 * _SEGMENT:  # a long unfinished line: what is safe to search now
            yield number, buffer[:_SEGMENT], first
            first, buffer = False, buffer[_SEGMENT - _OVERLAP :]
    if buffer:
        yield from _segments(number, (buffer.splitlines() or [""])[0], first)


@dataclass
class _Whole:
    """The patterns that may span lines, over overlapping windows of the streamed text."""

    libraries: set[str]
    settings: dict[str, str]
    code_settings: dict[str, str]
    tail: str = ""

    def feed(self, chunk: str) -> None:
        window = self.tail + chunk
        self.libraries.update(m["lib"] or m["js"] for m in _IMPORT.finditer(window))
        self.settings.update((m["key"], m["value"]) for m in _SETTING.finditer(window))
        for regex, key, value in _CODE_SETTINGS:
            if regex.search(window):
                self.code_settings.setdefault(key, value)
        tail = window[-_WINDOW_OVERLAP:]
        # start the next window at a line's start, so ``^`` there means what it says
        self.tail = tail[tail.find("\n") + 1 :] if "\n" in tail else tail

    def through(self, chunks: Iterator[str]) -> Iterator[str]:
        for chunk in chunks:
            self.feed(chunk)
            yield chunk


class OfflineHandler:
    """Runs on first-party code and configuration; never classifies a file."""

    name = "offline"
    version = "1"
    kinds: frozenset[str] = frozenset()

    def detect(self, artifact: ArtifactView) -> Detection | None:
        # every file of a role, wherever it is: third-party code and image layers included
        return Detection(UNCLASSIFIED, 0) if _role(artifact) else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        role = _role(artifact)
        assert role is not None  # noqa: S101 - only called after detect()
        whole_text = None  # only for what needs the file whole, up to _LIMIT
        python = role == "code" and name_of(artifact.ref).lower().endswith((".py", ".pyi"))
        if role == "vscode" or python:
            whole_text = read_prefix(artifact, _LIMIT) if artifact.size <= _LIMIT else None
        if role == "vscode":
            if whole_text is not None:
                self._vscode(artifact, whole_text, ctx)
            else:
                ctx.recorder.not_assessed(
                    tuple(sorted({rule for _, _, _, rule, _ in _VSCODE_DEFAULTS})),
                    Subject.of_artifact(artifact.ref),
                    tool=TOOL,
                    reason=f"VS Code settings larger than {_LIMIT >> 20} MiB are not parsed",
                )
        hits: dict[tuple[str, str], list[_Hit]] = {}

        def hit(key: tuple[str, str], found: _Hit) -> None:
            listed = hits.setdefault(key, [])
            if not listed or listed[-1].number != found.number:  # pieces of one line: once
                listed.append(found)

        patterns = list(_PATTERNS)
        if role == "shell":  # notebooks: notebook.cell.network covers installs
            patterns += _RUNTIME_SHELL
        meta: dict[str, object] = {}
        hub: list[dict[str, object]] = []
        seen_hub: set[tuple[str, int]] = set()
        images: list[dict[str, object]] = []
        stages: set[str] = set()
        hosts: dict[str, tuple[int, bool]] = {}
        # a Python file too large to parse whole is all code: wider, never narrower
        prose = _docstrings(whole_text) if python and whole_text is not None else set()
        whole = _Whole(set(), {}, {})
        in_prose = False
        for number, line, first in _pieces(whole.through(_chunks(artifact))):
            if first:  # a comment is decided by the start of its line
                in_prose = role != "notebook" and bool(_COMMENT.match(line) or number in prose)
            for pattern in patterns:
                if pattern.regex.search(line):
                    hit((pattern.rule, pattern.what), _Hit(number, line, pattern, in_prose))
            if role == "dockerfile" and first:
                if match := _DOCKER_FROM.match(line):
                    image = match["image"]
                    if match["stage"]:
                        stages.add(match["stage"].lower())
                    if image.lower() != "scratch" and image.lower() not in stages:
                        images.append(_ref("image", image, number, in_prose))
                if (match := _DOCKER_RUN.match(line)) and re.search(
                    f"{_INSTALL}|{_FETCH}", match["cmd"]
                ):
                    what = "the image build installs or fetches over the network"
                    pattern = _Pattern(_DL, _WB, M, what, _DOCKER_RUN)
                    hit((_DL, what), _Hit(number, line, pattern, in_prose))
            elif (
                role in ("manifest", "config") and first and (match := _MANIFEST_IMAGE.match(line))
            ):
                images.append(_ref("image", match["image"], number, in_prose))
            for match in _HUB_REF.finditer(line):
                if match["id"] in _LOCAL_BUILDERS:  # load_dataset("json"): a builder, not an id
                    if "://" in line:  # ... but data_files given as a URL is a download
                        what = "a built-in dataset loader reads from a URL"
                        pattern = _Pattern(_DL, _WB, M, what, _HUB_REF)
                        hit((_DL, what), _Hit(number, line, pattern, in_prose))
                    continue
                if (match["id"], number) in seen_hub:
                    continue
                seen_hub.add((match["id"], number))
                entry = _ref("id", match["id"], number, in_prose)
                # the text on the line, not proof (a comment can say it): marked, never skipped
                if "local_files_only=True" in line:
                    entry["localFilesOnly"] = "claimed on the line"
                hub.append(entry)
            for match in _CLIENT.finditer(line):
                if not _BASE_URL.search(match["args"]):
                    what = f"{match['client']} client without a base URL calls its vendor"
                    pattern = _Pattern(_AI, _EG, M, what, _CLIENT)
                    hit((_AI, what), _Hit(number, line, pattern, in_prose))
            if role in ("code", "config", "shell", "manifest", "dockerfile"):
                for match in _URL_HOST.finditer(line):
                    host = match["host"].lower()
                    # the first line in code if there is one, else the first in prose
                    if host not in hosts or (hosts[host][1] and not in_prose):
                        hosts[host] = (number, in_prose)
        self._record(ctx, artifact, hits)
        if hosts:
            origin = {"origin": THIRD_PARTY_ORIGIN} if third_party(artifact.ref) else {}
            ctx.recorder.fail(
                "offline.endpoint.external",
                Subject.of_artifact(artifact.ref),
                tool=TOOL,
                detail={
                    "what": f"names {len(hosts)} host(s)",
                    "hosts": [_host(h, n, p) for h, (n, p) in sorted(hosts.items())][:30],
                    **origin,
                },
                attributes={"impact": "informational", **origin},
            )
        else:
            ctx.recorder.passed("offline.endpoint.external")
        libraries = sorted(whole.libraries)
        settings = dict(whole.settings)
        for key, value in whole.code_settings.items():
            settings.setdefault(key, value)
        found: dict[str, object] = {
            "libraries": libraries,
            "settings": settings,
            "hubRefs": hub[:200],
            "images": images[:200],
        }
        meta.update({key: value for key, value in found.items() if value})
        return Inspection(kind=UNCLASSIFIED, metadata={"offline": meta} if meta else {})

    def _record(
        self,
        ctx: Context,
        view: ArtifactView,
        hits: dict[tuple[str, str], list[_Hit]],
    ) -> None:
        recorded = set()
        # A project's own tests and examples: recorded, at low severity, as for secrets
        test_path = bool(TEST_PATH.search(full_path(view.ref)))
        for (rule, what), found in sorted(hits.items()):
            code = [h for h in found if not h.prose]
            # code decides what is shown; a mention only in comments or docstrings says so
            shown = (code or found)[0]
            detail: dict[str, object] = {
                "what": what,
                "lines": [h.number for h in (code or found)][:50],
                "evidence": shown.line.strip()[:200],
            }
            if code and len(code) < len(found):
                detail["proseLines"] = [h.number for h in found if h.prose][:50]
            if shown.pattern.fix:
                detail["fix"] = dict(shown.pattern.fix)
            attributes = {"impact": shown.pattern.impact, "what": what}
            # for the policy to weigh, each on its own: never a lower severity here
            if test_path:
                detail["context"] = attributes["context"] = TEST_CONTEXT
            if not code:
                detail["looksLike"] = attributes["looksLike"] = PROSE_CONTEXT
            if third_party(view.ref):
                detail["origin"] = attributes["origin"] = THIRD_PARTY_ORIGIN
            ctx.recorder.fail(
                rule,
                Subject.of_artifact(view.ref, locator=f"line {shown.number}"),
                tool=TOOL,
                detail=detail,
                attributes=attributes,
                severity=shown.pattern.severity,
                discriminator=what,
            )
            recorded.add(rule)
        for rule in (_DL, _TEL, _AI, "offline.network.public-service"):
            if rule not in recorded:
                ctx.recorder.passed(rule)

    def _vscode(self, view: ArtifactView, text: str, ctx: Context) -> None:
        cleaned = re.sub(r"^\s*//.*$", "", text, flags=re.M)
        try:
            settings = json.loads(cleaned)
        except ValueError:
            return
        if not isinstance(settings, dict):
            return
        for key, default, wanted, rule, impact in _VSCODE_DEFAULTS:
            value = settings.get(key, default)
            if value != wanted:
                ctx.recorder.fail(
                    rule,
                    Subject.of_artifact(view.ref, locator=key),
                    tool=TOOL,
                    detail={
                        "setting": key,
                        "value": value,
                        "default": key not in settings,
                        "fix": {key: wanted},
                    },
                    attributes={"impact": impact, "what": key},
                    discriminator=key,
                )
