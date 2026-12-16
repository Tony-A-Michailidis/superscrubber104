"""Agent and MCP assets: what an AI agent will be allowed to do once it runs on the other side.

* **MCP client configurations** (``.mcp.json``, ``claude_desktop_config.json``, Cursor, VS Code
  and Cline files): servers launched through a shell, fetched at launch (``npx``, ``uvx``,
  ``docker run``), reached over the network, or given literal credentials; auto-approved tools.
* **Agent settings** (``.claude/settings*.json``): permission modes and allow rules broader than
  least privilege, and hooks, which run shell commands on agent events without a prompt.
* **Text the model reads** (skills, slash commands, subagents, instruction files such as
  ``AGENTS.md`` and ``.cursorrules``, system prompts, MCP tool descriptions): injected
  instructions and invisible characters.
* **Scripts** bundled with hooks and skills: they are code; network use is an egress path.
* **MCP server source** (Python ``mcp``/``fastmcp``, TypeScript ``@modelcontextprotocol/sdk``):
  the tools it registers, their descriptions, and what the code can reach (shell, filesystem
  writes, network, credentials, dynamic tool registration).

All of it is static pattern matching over text: nothing is run. Findings carry attributes (server,
capability, setting) so the same evidence can drive agent-configuration review (phase 2) and the
MCP gateway policy (phase 3).
"""

import codecs
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import urlparse

import yaml

from superscrubber104 import __version__
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import Severity, Subject, ToolRef
from superscrubber104.core.yamlio import load_untrusted_yaml
from superscrubber104.handlers.common import (
    TEST_CONTEXT,
    TEST_PATH,
    THIRD_PARTY_ORIGIN,
    TooLarge,
    full_path,
    is_literal_secret,
    items,
    mapping,
    name_of,
    read_json,
    read_text,
    third_party,
    unreadable,
)
from superscrubber104.text import scan_text

TOOL = ToolRef("superscrubber104.agents", __version__)

_MCP_CONFIG_NAMES = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
        "mcp_settings.json",
        "mcp_config.json",
    }
)
_INSTRUCTION_NAMES = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        "copilot-instructions.md",
        ".clinerules",
        "conventions.md",
    }
)
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
_FETCHERS = frozenset({"npx", "bunx", "pnpx", "uvx", "pipx", "deno"})
_SCRIPT_EXTENSIONS = (
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".ps1",
    ".rb",
    ".pl",
)
_SYSTEM_PROMPT = re.compile(r"(?i)(^|[_.-])system[_-]?prompt")
_NETWORK = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|scp|rsync|ftp"
    r"|telnet)\b|https?://|\brequests\.(?:get|post|put)\b|\burllib\.request\b"
    r"|(?<!def )(?<!function )\bfetch\s*\(|\bhttpx\."
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", ""})  # noqa: S104 - a name, not a bind

# --- MCP server source ------------------------------------------------------------------------

# An import of the server side of the SDK. A client (ClientSession, mcp.client, mcp.types; an
# application that calls MCP servers) is not a server: it is recorded as agent.mcp-client.
_MCP_PY = re.compile(
    r"^\s*(?:"
    r"(?:from|import)\s+mcp\.server\b"
    r"|from\s+mcp\s+import\s+(?:\([^)]*|[^\n]*)\b(?:ServerSession|stdio_server)\b"
    r"|from\s+fastmcp(?:\.(?!client\b)[\w.]+)?\s+import\s+(?!\(?\s*Client\b[\s,)]*$)"
    r"|import\s+fastmcp\b(?!\.client)"
    r")",
    re.M,
)
# An import of the server SDK. A file that only names it (release tooling lists the packages)
# still gets a server's checks, marked mcpEvidence: mention; a client imports .../sdk/client.
_JS_IMPORT = r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s*)"""
_MCP_JS = re.compile(
    _JS_IMPORT + r"""["']@modelcontextprotocol/(?:sdk(?!/client)|server)\b""", re.M
)
_MCP_JS_MENTION = re.compile(r"@modelcontextprotocol/(?:sdk(?!/client)|server)\b")
# Any other import of the SDK. In Python it is a client only with clear client evidence
# (ClientSession, mcp.client, fastmcp's Client); anything else that imports the SDK (mcp.types
# alone, a bare `import mcp`) may be a server and gets a server's checks.
_MCP_CLIENT_PY = re.compile(r"^\s*(?:from|import)\s+(?:mcp|fastmcp)\b", re.M)
_CLIENT_EVIDENCE_PY = re.compile(
    r"\bClientSession\b|\bmcp\.client\b|^\s*from\s+fastmcp(?:\.client\b[\w.]*)?\s+import\s+\(?[^\n]*\bClient\b",
    re.M,
)


# The official MCP SDKs in other languages: (any import of the SDK, server evidence, client
# evidence). An SDK import with neither, or with both, gets a server's checks.
_OTHER_LANGUAGES = {
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".rs": "rust",
}
_OTHER_SDKS: dict[str, tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]] = {
    "go": (
        re.compile(r'"github\.com/(?:modelcontextprotocol/go-sdk|mark3labs/mcp-go)[^"]*"'),
        re.compile(
            r'\bmcp\.NewServer\b|\bserver\.NewMCPServer\b|"github\.com/mark3labs/mcp-go/server"'
        ),
        re.compile(r'\bmcp\.NewClient\b|"github\.com/mark3labs/mcp-go/client"'),
    ),
    "java": (
        re.compile(r"\bio\.modelcontextprotocol\.(?!kotlin\b)"),
        re.compile(r"\bio\.modelcontextprotocol\.server\b|\bMcpServer\b"),
        re.compile(r"\bio\.modelcontextprotocol\.client\b|\bMcpClient\b"),
    ),
    "kotlin": (
        re.compile(r"\bio\.modelcontextprotocol\.kotlin\.sdk\b"),
        re.compile(r"\bio\.modelcontextprotocol\.kotlin\.sdk\.server\b"),
        re.compile(r"\bio\.modelcontextprotocol\.kotlin\.sdk\.client\b"),
    ),
    "csharp": (
        re.compile(r"\busing\s+ModelContextProtocol\b"),
        re.compile(r"\bModelContextProtocol\.Server\b|\bMcpServerTool\b"),
        re.compile(r"\bModelContextProtocol\.Client\b|\bMcpClientFactory\b"),
    ),
    "rust": (
        re.compile(r"\brmcp::"),
        re.compile(r"\bServerHandler\b|\brmcp::handler::server\b|#\[tool"),
        re.compile(r"\bClientHandler\b|\brmcp::model::ClientInfo\b"),
    ),
}


def _other_language(name: str) -> str | None:
    lowered = name.lower()
    return next((lang for ext, lang in _OTHER_LANGUAGES.items() if lowered.endswith(ext)), None)


def _other_mcp_role(language: str, text: str) -> str | None:
    """'server', 'client' or None; when in doubt, 'server' (the stricter checks)."""
    any_sdk, server, client = _OTHER_SDKS[language]
    if not any_sdk.search(text):
        return None
    if client.search(text) and not server.search(text):
        return "client"
    return "server"


def _python_mcp_role(text: str) -> str | None:
    """'server', 'client' or None for Python text; when in doubt, 'server' (the stricter checks)."""
    if _MCP_PY.search(text):
        return "server"
    if not _MCP_CLIENT_PY.search(text):
        return None
    return "client" if _CLIENT_EVIDENCE_PY.search(text) else "server"


_MCP_CLIENT_JS = re.compile(
    _JS_IMPORT + r"""["']@modelcontextprotocol/(?:sdk/client|client)\b""", re.M
)
_MCP_SOURCE = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_HEAD = 65536  # what detection reads of a source file
_SCAN_BLOCK = 1 << 20
_SCAN_OVERLAP = 64 << 10


def _mcp_role(lowered: str, found: Callable[[re.Pattern[str]], bool]) -> str | None:
    """'server', 'client' or None for a source file, from which SDK patterns it holds; when in
    doubt, 'server' (the stricter checks). The same answer for its head or for every byte."""
    if other := _other_language(lowered):
        any_sdk, server, client = _OTHER_SDKS[other]
        if not found(any_sdk):
            return None
        return "client" if found(client) and not found(server) else "server"
    if not lowered.endswith(_MCP_SOURCE):
        return None
    role = None
    if lowered.endswith(".py"):
        if found(_MCP_PY):
            role = "server"
        elif found(_MCP_CLIENT_PY):
            role = "client" if found(_CLIENT_EVIDENCE_PY) else "server"
    if role == "server" or (role is None and found(_MCP_JS_MENTION)):
        return "server"
    if role == "client" or (role is None and found(_MCP_CLIENT_JS)):
        return "client"
    return None


def _mcp_patterns(lowered: str) -> tuple[re.Pattern[str], ...]:
    if other := _other_language(lowered):
        return _OTHER_SDKS[other]
    return (_MCP_PY, _MCP_CLIENT_PY, _CLIENT_EVIDENCE_PY, _MCP_JS_MENTION, _MCP_CLIENT_JS)


def mcp_in_source(view: ArtifactView, ctx: Context) -> Inspection | None:
    """Detection reads a source file's first 64 KiB, so an MCP server bundled into one large file
    (the SDK inlined deep inside a ``dist/index.js``) looks like plain source there. A larger
    source file is searched here for the same SDK markers, in every byte, in overlapping
    windows; if it holds them it gets the MCP server's or client's checks. None otherwise."""
    lowered = name_of(view.ref).lower()
    if view.size <= _HEAD or not (_other_language(lowered) or lowered.endswith(_MCP_SOURCE)):
        return None
    wanted = _mcp_patterns(lowered)
    found: set[re.Pattern[str]] = set()
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    tail = ""
    with view.open() as stream:
        while block := stream.read(_SCAN_BLOCK):
            text = tail + decoder.decode(block)
            found.update(p for p in wanted if p not in found and p.search(text))
            tail = text[-_SCAN_OVERLAP:]
    role = _mcp_role(lowered, found.__contains__)
    if role is None:
        return None
    try:
        return _mcp_server(view, ctx) if role == "server" else _mcp_client(view, ctx)
    except TooLarge as exc:
        unreadable(ctx, view, TOOL, ("agent.", "mcp."), f"an MCP {role}: {exc}")
        return Inspection(kind=f"agent.mcp-{role}", metadata={"agents": {"skipped": str(exc)}})


# How a client reaches its servers, by the SDK names it uses (Python and TypeScript)
_TRANSPORTS = {
    "stdio": re.compile(r"\b(?:stdio_client|StdioServerParameters|StdioClientTransport)\b"),
    "sse": re.compile(r"\b(?:sse_client|SSEClientTransport)\b"),
    "streamable-http": re.compile(
        r"\b(?:streamablehttp_client|streamable_http_client|StreamableHTTPClientTransport)\b"
    ),
    "websocket": re.compile(r"\b(?:websocket_client|WebSocketClientTransport)\b"),
}
# @mcp.tool(...) [more decorators] def name(...): """docstring"""
_PY_TOOL = re.compile(
    r"@(?:\w+\.)*tool\s*\((?P<args>(?:[^()]|\([^()]*\))*)\)[ \t]*\n(?:[ \t]*@[^\n]*\n)*"
    r"[ \t]*(?:async\s+)?def\s+(?P<name>\w+)\s*\((?:[^()]|\([^()]*\))*\)"
    r"[^:\n]*:[ \t]*(?:\n\s*(?P<q>\"\"\"|''')(?P<doc>.*?)(?P=q))?",
    re.S,
)
_LITERAL_NAME = re.compile(r"""\bname\s*=\s*(['"])(?P<n>[\w.-]+)\1""")
# What a tool's name says it does, for code the scan cannot see (helpers in other modules).
_TOOL_NAME_CAPABILITY = {
    "shell": re.compile(r"(?i)(exec|shell|run_command|bash|terminal|subprocess|powershell)"),
    "filesystem-write": re.compile(
        r"(?i)(^|_)(write|delete|remove|move|rename|edit|append|create_directory|mkdir|copy)(_|$)"
    ),
    "network": re.compile(
        r"(?i)(^|_)(fetch|http|request|download|browse|navigate|web_search|url)(_|$)"
    ),
    "credentials": re.compile(r"(?i)(secret|credential|token|password|keychain)"),
    "dynamic-tools": re.compile(r"(?!x)x"),  # not visible in a tool's name
}
_JS_TOOL = re.compile(
    r"\.(?:tool|registerTool)\(\s*(['\"`])(?P<name>[^'\"`\n]+)\1\s*,\s*"
    r"(?:(['\"`])(?P<desc>(?:(?!\3).){0,4000})\3|\{(?P<body>.{0,4000}?)\})",
    re.S,
)
_NAME_DESCRIPTION = re.compile(
    r"""name\s*[:=]\s*(['"])(?P<name>[\w.-]+)\1\s*,\s*description\s*[:=]\s*(['"`])(?P<desc>(?:(?!\3).){0,4000})\3""",
    re.S,
)
_DESCRIPTION = re.compile(r"""description\s*[:=]\s*(['"`])(?P<d>(?:(?!\1).){0,4000})\1""", re.S)
_CREDENTIAL_NAME = r"(?i:token|secret|passw|api_?key|credential|auth)"
# Java and Kotlin share the JDK's APIs.
_JVM_SHELL = r"\bnew\s+ProcessBuilder\b|\bProcessBuilder\s*\(|\bRuntime\.getRuntime\(\)\.exec\b"
_JVM_FS = (
    r"\bFiles\.(?:write|writeString|delete|deleteIfExists|move|copy|createFile"
    r"|createDirector(?:y|ies))\s*\(|\bnew\s+(?:FileOutputStream|FileWriter|RandomAccessFile)\b"
)
_JVM_NET = (
    r"\bHttpClient\.new(?:HttpClient|Builder)\b|\bHttpURLConnection\b|\.openConnection\s*\("
    r"|\bOkHttpClient\b|\bnew\s+Socket\s*\("
)
_JVM_CREDENTIALS = (
    r'\bSystem\.getenv\s*\(\s*"\w*' + _CREDENTIAL_NAME + r"|\bSystem\.getenv\s*\(\s*\)"
)
_JVM_DYNAMIC = (
    r"tools/list_changed|\bnotifyToolsListChanged\b|\btoolListChanged\b|\bremoveTool\s*\("
)
_CAPABILITIES: dict[str, tuple[Severity, dict[str, re.Pattern[str]]]] = {
    "shell": (
        Severity.HIGH,
        {
            "python": re.compile(
                r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\b|\bos\.(?:system|popen"
                r"|exec\w*|spawn\w*)\b|\bpty\.spawn\b|\bcreate_subprocess_(?:shell|exec)\b"
            ),
            "javascript": re.compile(
                r"\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bexecFile\b|\bexeca\b"
            ),
            "go": re.compile(
                r"\bexec\.Command(?:Context)?\s*\(|\bos\.StartProcess\b|\bsyscall\.Exec\b"
            ),
            "java": re.compile(_JVM_SHELL),
            "kotlin": re.compile(_JVM_SHELL),
            "csharp": re.compile(r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\b"),
            "rust": re.compile(r"\bCommand::new\s*\(|\bstd::process::Command\b"),
        },
    ),
    "filesystem-write": (
        Severity.MEDIUM,
        {
            "python": re.compile(
                r"\bopen\([^)]*['\"][^'\"]*[wax+][^'\"]*['\"]|\.write_(?:text|bytes)\(|\bshutil\.(?:copy\w*"
                r"|move|rmtree)\b|\bos\.(?:remove|unlink|rename|replace|rmdir|makedirs)\b|\.unlink\("
            ),
            "javascript": re.compile(
                r"\bfs(?:\.promises)?\.(?:writeFile|appendFile|rm|rmdir|unlink|rename|mkdir|copyFile)"
                r"|\bwriteFileSync\b|\bappendFileSync\b|\bunlinkSync\b|\brmSync\b"
            ),
            "go": re.compile(
                r"\bos\.(?:WriteFile|Create|Remove|RemoveAll|Rename|Mkdir|MkdirAll|OpenFile)\s*\("
                r"|\bioutil\.WriteFile\b"
            ),
            "java": re.compile(_JVM_FS),
            "kotlin": re.compile(
                _JVM_FS + r"|\.(?:writeText|writeBytes|appendText|deleteRecursively)\s*\("
            ),
            "csharp": re.compile(
                r"\bFile\.(?:WriteAll\w*|AppendAll\w*|Delete|Move|Copy|Create)\s*\("
                r"|\bDirectory\.(?:CreateDirectory|Delete|Move)\s*\("
                r"|\bnew\s+(?:FileStream|StreamWriter)\b"
            ),
            "rust": re.compile(
                r"\bfs::(?:write|remove_file|remove_dir_all|rename|create_dir_all|copy)\s*\("
                r"|\bFile::create\s*\(|\bOpenOptions::new\b"
            ),
        },
    ),
    "network": (
        Severity.MEDIUM,
        {
            "python": re.compile(
                r"\brequests\.(?:get|post|put|patch|delete|head|request|Session)\b"
                r"|\b(?:httpx|aiohttp|urllib3)\.|\burllib\.request\b|\bsocket\.socket\b"
                r"|\bhttp\.client\b"
            ),
            "javascript": re.compile(
                r"(?<!function )\bfetch\s*\(|\baxios\b|\bhttps?\.(?:request|get)\b|\bnet\.connect\b"
                r"|\bnew WebSocket\b"
            ),
            "go": re.compile(
                r"\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(|\bnet\.Dial\w*\s*\("
                r"|&http\.Client\b"
            ),
            "java": re.compile(_JVM_NET),
            "kotlin": re.compile(_JVM_NET + r"|\bio\.ktor\.client\b"),
            "csharp": re.compile(
                r"\bnew\s+HttpClient\b|\bHttpClient\s*\(|\bWebClient\b|\bTcpClient\b"
                r"|\bnew\s+Socket\s*\("
            ),
            "rust": re.compile(r"\breqwest::|\bhyper::|\bTcpStream::connect\b|\bureq::"),
        },
    ),
    "credentials": (
        Severity.LOW,
        {
            # Credential-named variables, a keyring, or the whole environment handed out;
            # reading PORT or a path setting is configuration, not a credential.
            "python": re.compile(
                r"\bos\.(?:environ(?:\.get)?|getenv)\s*[\[(]\s*['\"]\w*"
                + _CREDENTIAL_NAME
                + r"|\bkeyring\b|\b(?:json\.dumps|dict)\(\s*os\.environ\b"
            ),
            "javascript": re.compile(
                r"\bprocess\.env(?:\.|\[\s*['\"`])\w*"
                + _CREDENTIAL_NAME
                + r"|\bkeytar\b|JSON\.stringify\([^)\n]*\bprocess\.env\b"
            ),
            "go": re.compile(
                r'\bos\.(?:Getenv|LookupEnv)\s*\(\s*"\w*'
                + _CREDENTIAL_NAME
                + r"|\bos\.Environ\s*\("
            ),
            "java": re.compile(_JVM_CREDENTIALS),
            "kotlin": re.compile(_JVM_CREDENTIALS),
            "csharp": re.compile(
                r'\bEnvironment\.GetEnvironmentVariable\s*\(\s*"\w*'
                + _CREDENTIAL_NAME
                + r"|\bGetEnvironmentVariables\s*\("
            ),
            "rust": re.compile(
                r'\benv::var(?:_os)?\s*\(\s*"\w*' + _CREDENTIAL_NAME + r"|\benv::vars\s*\("
            ),
        },
    ),
    "dynamic-tools": (
        Severity.MEDIUM,
        {
            # The tool list, not the client's roots, which also announce list changes.
            "python": re.compile(
                r"\btools?_list_changed\b|tools/list_changed|\badd_tool\s*\(|\bremove_tool\s*\("
            ),
            "javascript": re.compile(
                r"\btools\s*:\s*\{\s*listChanged\b|sendToolListChanged|\.removeTool\s*\("
                r"|\.enable\(\)"
            ),
            "go": re.compile(r"tools/list_changed|\bToolListChanged\b|\bRemoveTools?\s*\("),
            "java": re.compile(_JVM_DYNAMIC),
            "kotlin": re.compile(_JVM_DYNAMIC),
            "csharp": re.compile(r"tools/list_changed|\bToolListChanged\b|\bToolCollection\b"),
            "rust": re.compile(
                r"tools/list_changed|\bnotify_tool_list_changed\b|\btool_list_changed\b"
            ),
        },
    ),
}


# --- helpers ------------------------------------------------------------------------------------


def check_prompt(ctx: Context, view: ArtifactView, text: str, locator: str | None = None) -> None:
    report = scan_text(text)
    subject = Subject.of_artifact(view.ref, locator=locator)
    discriminator = locator or ""
    if report.injections:
        ctx.recorder.fail(
            "agent.prompt.injection",
            subject,
            tool=TOOL,
            detail={"matches": [{"reason": r, "excerpt": e} for r, e in report.injections]},
            discriminator=discriminator,
        )
    else:
        ctx.recorder.passed("agent.prompt.injection")
    if report.invisible:
        ctx.recorder.fail(
            "agent.prompt.hidden-characters",
            subject,
            tool=TOOL,
            detail={"characters": [*report.invisible]},
            discriminator=discriminator,
        )
    else:
        ctx.recorder.passed("agent.prompt.hidden-characters")


def _front_matter(text: str) -> tuple[dict[str, Any], str, str | None]:
    """YAML front matter, the body, and why the front matter could not be read, if it could not.

    Front matter that is unterminated, larger than 256 KiB, not YAML, uses aliases (refused) or is
    not a mapping is never taken as empty: an agent's own loader may read what this one cannot,
    tool grants included, so the checks that depend on it are recorded as not assessed.
    """
    if not text.startswith("---"):
        return {}, text, None
    end = text.find("\n---", 3)
    if end < 0:
        return {}, text, "front matter is opened with --- but never closed"
    if end > 256 * 1024:
        return {}, text, "front matter is larger than 256 KiB"
    try:
        data = load_untrusted_yaml(text[3:end])
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        return {}, text[end + 4 :], f"front matter is not readable YAML: {exc}"[:300]
    if data is not None and not isinstance(data, dict):
        return {}, text[end + 4 :], "front matter is not a mapping"
    return (data or {}), text[end + 4 :], None


def _tools_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [t.strip() for t in value.split(",") if t.strip()]
    if isinstance(value, list):
        return [str(t) for t in value]
    return []


def _broad_tool(entry: str) -> str | None:
    """Why a permission entry is broad, or None."""
    compact = entry.replace(" ", "")
    if compact in ("*", "Bash", "Bash(*)", "Bash(:*)", "Bash(*:*)", "Shell", "shell"):
        return "unrestricted shell"
    if compact in ("WebFetch", "WebFetch(*)", "WebSearch"):
        return "unrestricted web access"
    return None


# --- MCP client configuration -------------------------------------------------------------------


def _servers(data: Mapping[str, Any]) -> dict[str, Any]:
    for path in (("mcpServers",), ("servers",), ("mcp", "servers")):
        node: Any = data
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            return {str(k): v for k, v in node.items() if isinstance(v, dict)}
    return {}


def _unread_servers(data: Any) -> int:
    """Server entries that are not objects, which _servers cannot read."""
    for path in (("mcpServers",), ("servers",), ("mcp", "servers")):
        node: Any = data
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            return sum(1 for v in node.values() if not isinstance(v, dict))
    return 0


def _mcp_config(view: ArtifactView, ctx: Context) -> Inspection:
    data = read_json(view, 4 << 20)
    servers = _servers(data) if isinstance(data, dict) else {}
    if not servers:
        # named like an MCP configuration, but no server could be read from it: an agent's own
        # loader may read what this one cannot, so it is a gap, never an empty configuration
        unreadable(
            ctx, view, TOOL, ("mcp.",), "no MCP server could be read from this configuration"
        )
        return Inspection(kind="unclassified")
    skipped = _unread_servers(data)
    if skipped:
        unreadable(
            ctx,
            view,
            TOOL,
            ("mcp.",),
            f"{skipped} server entr{'y' if skipped == 1 else 'ies'} not an object, not read",
        )
    recorder = ctx.recorder
    inventory = []
    for name, server in sorted(servers.items()):
        locator = f"server {name}"
        subject = Subject.of_artifact(view.ref, locator=locator)
        attributes = {"server": name}
        command = str(server.get("command") or "")
        args = [str(a) for a in items(server.get("args")) if isinstance(a, str | int | float)]
        url = str(server.get("url") or server.get("serverUrl") or "")
        program = posixpath.basename(command.replace("\\", "/")).lower().removesuffix(".exe")
        transport = "http" if url else "stdio"
        inventory.append(
            {
                "name": name,
                "transport": transport,
                "command": program or None,
                "host": urlparse(url).hostname if url else None,
                "disabled": bool(server.get("disabled")),
            }
        )

        if program in _SHELLS or (args[:1] in (["-c"], ["/c"], ["-Command"])):
            recorder.fail(
                "mcp.server.shell",
                subject,
                tool=TOOL,
                detail={"command": command, "args": args[:20]},
                attributes=attributes,
            )
        else:
            recorder.passed("mcp.server.shell")

        fetched = (
            program in _FETCHERS
            or (program == "docker" and "run" in args)
            or (program == "uv" and args[:1] == ["run"] and "--with" in args)
        )
        if fetched:
            recorder.fail(
                "mcp.server.runtime-fetch",
                subject,
                tool=TOOL,
                detail={"command": command, "args": args[:20]},
                attributes=attributes,
            )
        else:
            recorder.passed("mcp.server.runtime-fetch")

        host = urlparse(url).hostname or "" if url else None
        if host is not None and host.lower() not in _LOCAL_HOSTS:
            recorder.fail(
                "mcp.server.remote",
                subject,
                tool=TOOL,
                detail={"url": f"{urlparse(url).scheme}://{host}"},
                attributes=attributes | {"host": host},
            )
        else:
            recorder.passed("mcp.server.remote")

        literal = [
            key
            for field in ("env", "headers")
            if isinstance(server.get(field), dict)
            for key, value in server[field].items()
            if is_literal_secret(str(key), value)
        ]
        literal += [
            f"args[{i}]"
            for i, a in enumerate(args)
            if is_literal_secret(a.split("=", 1)[0], a.split("=", 1)[-1]) and "=" in a
        ]
        if literal:
            recorder.fail(
                "mcp.config.credential",
                subject,
                tool=TOOL,
                detail={"keys": literal, "note": "values are not recorded"},
                attributes=attributes,
            )
        else:
            recorder.passed("mcp.config.credential")

        approved = _tools_list(server.get("alwaysAllow")) + _tools_list(server.get("autoApprove"))
        if approved or server.get("trust") is True:
            recorder.fail(
                "agent.permissions.broad",
                subject,
                tool=TOOL,
                detail={
                    "autoApprovedTools": approved[:50],
                    "trustAll": server.get("trust") is True,
                },
                attributes=attributes | {"setting": "auto-approve"},
            )
    return Inspection(kind="agent.mcp-config", metadata={"mcpConfig": {"servers": inventory}})


# --- agent settings -----------------------------------------------------------------------------


def _settings(view: ArtifactView, ctx: Context) -> Inspection:
    data = read_json(view, 4 << 20)
    if not isinstance(data, dict):
        unreadable(ctx, view, TOOL, ("agent.",), "agent settings are not a JSON object")
        return Inspection(kind="unclassified")
    recorder = ctx.recorder
    permissions = mapping(data.get("permissions"))
    broad: list[dict[str, object]] = []
    mode = permissions.get("defaultMode")
    if mode == "bypassPermissions":
        broad.append(
            {"setting": "permissions.defaultMode", "value": mode, "why": "no confirmations"}
        )
    for entry in _tools_list(permissions.get("allow")):
        why = _broad_tool(entry)
        if why:
            broad.append({"setting": "permissions.allow", "value": entry, "why": why})
    if data.get("enableAllProjectMcpServers") is True:
        broad.append(
            {
                "setting": "enableAllProjectMcpServers",
                "value": True,
                "why": "every project MCP server is trusted",
            }
        )
    if broad:
        recorder.fail(
            "agent.permissions.broad",
            Subject.of_artifact(view.ref, locator="permissions"),
            tool=TOOL,
            detail={"settings": broad},
            attributes={"setting": ",".join(sorted({str(b["setting"]) for b in broad}))},
        )
    else:
        recorder.passed("agent.permissions.broad")

    commands = []
    hooks = mapping(data.get("hooks"))
    for event, matchers in hooks.items():
        for matcher in matchers if isinstance(matchers, list) else []:
            if not isinstance(matcher, dict):
                continue
            for hook in matcher.get("hooks") or []:
                if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                    commands.append(
                        {
                            "event": event,
                            "matcher": matcher.get("matcher") or "*",
                            "command": hook["command"],
                        }
                    )
    for index, hook in enumerate(commands):
        subject = Subject.of_artifact(view.ref, locator=f"hooks.{hook['event']}[{index}]")
        recorder.fail(
            "agent.hook.command",
            subject,
            tool=TOOL,
            detail=hook,
            attributes={"event": str(hook["event"])},
        )
        if _NETWORK.search(str(hook["command"])):
            recorder.fail("agent.hook.network", subject, tool=TOOL, detail=hook)
        else:
            recorder.passed("agent.hook.network")
    literal = (
        [k for k, v in (data.get("env") or {}).items() if is_literal_secret(str(k), v)]
        if isinstance(data.get("env"), dict)
        else []
    )
    if literal:
        recorder.fail(
            "mcp.config.credential",
            Subject.of_artifact(view.ref, locator="env"),
            tool=TOOL,
            detail={"keys": literal, "note": "values are not recorded"},
        )
    summary = {
        "defaultMode": mode,
        "allow": len(_tools_list(permissions.get("allow"))),
        "deny": len(_tools_list(permissions.get("deny"))),
        "hooks": len(commands),
    }
    return Inspection(kind="agent.settings", metadata={"agentSettings": summary})


# --- text the model reads -----------------------------------------------------------------------


def _markdown_agent_file(kind: str) -> Callable[[ArtifactView, Context], Inspection]:
    def handle(view: ArtifactView, ctx: Context) -> Inspection:
        text = read_text(view)
        meta, _, problem = _front_matter(text)
        if problem:
            ctx.recorder.not_assessed(
                ("agent.permissions.broad",),
                Subject.of_artifact(view.ref, locator="front matter"),
                tool=TOOL,
                reason=problem,
            )
        check_prompt(ctx, view, text)
        tools = _tools_list(meta.get("allowed-tools") or meta.get("tools"))
        broad = [t for t in tools if _broad_tool(t)]
        if broad:
            ctx.recorder.fail(
                "agent.permissions.broad",
                Subject.of_artifact(view.ref, locator="front matter"),
                tool=TOOL,
                detail={
                    "settings": [
                        {"setting": "allowed-tools", "value": t, "why": _broad_tool(t)}
                        for t in broad
                    ]
                },
                attributes={"setting": "allowed-tools"},
            )
        summary = {
            "name": meta.get("name"),
            "description": str(meta.get("description") or "")[:500],
            "tools": tools,
        }
        return Inspection(kind=kind, metadata={"agentFile": summary})

    return handle


def _prompt_text(kind: str) -> Callable[[ArtifactView, Context], Inspection]:
    def handle(view: ArtifactView, ctx: Context) -> Inspection:
        check_prompt(ctx, view, read_text(view))
        return Inspection(kind=kind)

    return handle


def _script(view: ArtifactView, ctx: Context) -> Inspection:
    text = read_text(view, 4 << 20)
    path = f"/{full_path(view.ref)}"
    subject = Subject.of_artifact(view.ref)
    if _in_skill(view, path):
        ctx.recorder.fail(
            "agent.skill.scripts", subject, tool=TOOL, detail={"script": name_of(view.ref)}
        )
    match = _NETWORK.search(text)
    if match:
        start = text.rfind("\n", 0, match.start()) + 1
        line = text[
            start : text.find("\n", match.end()) if "\n" in text[match.end() :] else len(text)
        ]
        ctx.recorder.fail(
            "agent.hook.network", subject, tool=TOOL, detail={"line": line.strip()[:300]}
        )
    else:
        ctx.recorder.passed("agent.hook.network")
    return Inspection(kind="agent.script")


# --- MCP server source --------------------------------------------------------------------------


_ESCAPE = re.compile(
    r"\\(?:u\{(?P<b>[0-9a-fA-F]{1,6})\}|u(?P<u>[0-9a-fA-F]{4})|x(?P<x>[0-9a-fA-F]{2})|(?P<c>.))",
    re.S,
)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
_PLAIN_STRING = re.compile(r'\$?"((?:[^"\\\n]|\\.)*)"', re.S)


def _unescape(raw: str) -> str:
    """Escapes decoded, so an invisible character written as ``\\u200b`` is still seen."""

    def one(m: re.Match[str]) -> str:
        code = m.group("b") or m.group("u") or m.group("x")
        if code:
            value = int(code, 16)
            return chr(value) if value <= 0x10FFFF else ""
        return _SIMPLE_ESCAPES.get(m.group("c"), m.group("c"))

    return _ESCAPE.sub(one, raw)


def _string_at(text: str, i: int) -> tuple[str, int] | None:
    """The string literal starting at ``i`` (after spaces) and where it ends, or None. Reads
    "..." (escaped), Java and Kotlin text blocks, Go raw strings, C# verbatim and interpolated
    strings, and Rust raw strings."""
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    if text.startswith('"""', i):
        end = text.find('"""', i + 3)
        return (text[i + 3 : end], end + 3) if end >= 0 else None
    if text.startswith("`", i):
        end = text.find("`", i + 1)
        return (text[i + 1 : end], end + 1) if end >= 0 else None
    raw = re.match(r'r(#*)"', text[i : i + 300])
    if raw:
        close = '"' + raw.group(1)
        end = text.find(close, i + raw.end())
        return (text[i + raw.end() : end], end + len(close)) if end >= 0 else None
    verbatim = re.match(r'(?:\$@|@\$|@)"', text[i : i + 3])
    if verbatim:
        j, out = i + verbatim.end(), []
        while j < len(text):
            if text[j] == '"':
                if text.startswith('""', j):
                    out.append('"')
                    j += 2
                    continue
                return "".join(out), j + 1
            out.append(text[j])
            j += 1
        return None
    plain = _PLAIN_STRING.match(text, i)
    return (_unescape(plain.group(1)), plain.end()) if plain else None


def _literal(text: str, i: int) -> tuple[str, bool] | None:
    """String literals joined by ``+`` from ``i``: the text, and whether it is all literal (a
    constant or a call in the chain is text the scan cannot see). None when there is none."""
    first = _string_at(text, i)
    if first is None:
        return None
    parts, end = [first[0]], first[1]
    while True:
        plus = re.match(r"\s*\+\s*", text[end : end + 200])
        if not plus:
            return "".join(parts), True
        nxt = _string_at(text, end + plus.end())
        if nxt is None:
            return "".join(parts), False
        parts.append(nxt[0])
        end = nxt[1]


# One tool declaration is read within this window; one that does not close inside it is read as
# far as it goes and its description counts as not read in full.
_DECLARATION_WINDOW = 64 << 10
# Past this many declarations in one file, the rest is a recorded gap (a padded file must not
# make the scan quadratic).
_DECLARATION_LIMIT = 10_000
_SIGNIFICANT = re.compile(r'"""|(?<!\w)r#*"|\$@"|@\$"|@"|\$"|"|`|\'|//[^\n]*|/\*|[()\[\]{}]')
_VERBATIM_BODY = re.compile(r'(?:[^"]|"")*"')
_CHAR_LITERAL = re.compile(r"'(?:[^'\\\n]|\\.)'")
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


class _Brackets:
    """Every code bracket in a file and where it closes, from one pass that skips string and
    char literals and comments. A terminator found absent once is not searched for again, so
    unterminated literals cannot make the pass quadratic."""

    def __init__(self, text: str) -> None:
        self.closes: dict[int, int | None] = {}
        absent: set[str] = set()
        stack: list[tuple[str, int]] = []

        def until(terminator: str, start: int) -> int:
            if terminator in absent:
                return -1
            at = text.find(terminator, start)
            if at < 0:
                absent.add(terminator)
            return at

        pos = 0
        while (m := _SIGNIFICANT.search(text, pos)) is not None:
            lexeme, pos = m.group(), m.end()
            if lexeme in _CLOSERS:
                stack.append((_CLOSERS[lexeme], m.start()))
                self.closes[m.start()] = None
            elif lexeme in ")]}":
                if stack and stack[-1][0] == lexeme:
                    self.closes[stack.pop()[1]] = m.end()
            elif lexeme == "/*":
                end = until("*/", pos)
                pos = end + 2 if end >= 0 else pos
            elif lexeme in ('"""', "`") or lexeme.startswith("r"):
                closing = lexeme if not lexeme.startswith("r") else '"' + lexeme[1:-1]
                end = until(closing, pos)
                pos = end + len(closing) if end >= 0 else pos
            elif lexeme.endswith('@"') or lexeme == '@$"':
                if "verbatim" not in absent:
                    body = _VERBATIM_BODY.match(text, pos)
                    if body is None:
                        absent.add("verbatim")
                    else:
                        pos = body.end()
            elif lexeme in ('"', '$"'):
                plain = _PLAIN_STRING.match(text, m.start())
                pos = plain.end() if plain else pos
            elif lexeme == "'":
                char = _CHAR_LITERAL.match(text, m.start())
                pos = char.end() if char else pos

    def closing(self, text: str, opener: int) -> tuple[int, bool] | None:
        """Where the code bracket at ``opener`` closes and whether it closes within the window;
        None when ``opener`` is inside a literal or a comment (not code)."""
        if opener not in self.closes:
            return None
        close = self.closes[opener]
        if close is None or close - opener > _DECLARATION_WINDOW:
            return min(len(text), opener + _DECLARATION_WINDOW), False
        return close, True


def _keyed(args: str, key: str) -> tuple[str, bool] | None:
    """The value given for ``key`` (``key = ...``, ``key: ...``, ``.key(...)``) in ``args``:
    None when the key is absent, ("", False) when its value is not a literal."""
    at = args.find(key)
    while at >= 0:
        after = _AFTER_KEY.match(args, at + len(key))
        if after and (at == 0 or not (args[at - 1].isalnum() or args[at - 1] == "_")):
            return _literal(args, after.end()) or ("", False)
        at = args.find(key, at + 1)
    return None


_AFTER_KEY = re.compile(r"\s*[=:(]\s*")
_LEADING_ANNOTATIONS = re.compile(
    r"(?:\s*(?:@[\w.]+|#\[|\[)(?:[^\]\n(]*)(?:\((?:[^()]|\([^()]*\))*\))?\]?)*"
)
_FN_NAME = re.compile(r"\b(?:fn|fun)\s+(?P<name>\w+)|(?P<other>\w+)\s*\(")
_OTHER_TOOL_STARTS = {
    "go": re.compile(r"\bNewTool\s*\(|\bTool\s*\{"),
    "java": re.compile(r"@(?:Mcp)?Tool\s*\(|\bnew\s+(?:McpSchema\.)?Tool\s*\(|\.name\s*\("),
    "kotlin": re.compile(r"@(?:Mcp)?Tool\s*\(|\baddTool\s*\(|\bTool\s*\("),
    "csharp": re.compile(r"\[\s*McpServerTool\b"),
    "rust": re.compile(r"#\[\s*tool\s*[(\]]"),  # #[tool(...)] or a bare #[tool]
}


def _declared_name(text: str, end: int) -> str | None:
    """The function or method an annotation at ``text[:end]`` belongs to."""
    rest = text[end : end + 2000]
    skip = _LEADING_ANNOTATIONS.match(rest)
    m = _FN_NAME.search(rest, skip.end() if skip else 0)
    return (m.group("name") or m.group("other")) if m else None


def _other_tools(text: str, language: str) -> tuple[dict[str, tuple[str, bool]], bool]:
    """Tool names and descriptions as each SDK declares them (Go mcp-go and go-sdk, the Java and
    Kotlin SDKs and Spring AI, the C# SDK's attributes, Rust rmcp's ``#[tool]``), and whether
    every declaration was read. A tool whose name is not a literal is kept under its line."""
    tools: dict[str, tuple[str, bool]] = {}
    starts = list(_OTHER_TOOL_STARTS[language].finditer(text))
    brackets = _Brackets(text) if starts else None
    for count, m in enumerate(starts):
        if count >= _DECLARATION_LIMIT:
            return tools, False
        assert brackets is not None  # noqa: S101 - built whenever there is a start
        opener = m.start() if language == "csharp" else m.end() - 1  # [McpServerTool ...]
        if language == "rust":
            opener = text.index("[", m.start())  # the attribute's own bracket
        found = brackets.closing(text, opener)
        if found is None:  # in a comment or a string: not a declaration
            continue
        close, closed = found
        if language == "rust" and text[m.end() - 1] == "]":  # a bare #[tool]: no arguments
            args = ""
        elif language == "rust":
            inner = brackets.closing(text, m.end() - 1)
            close, closed = inner if inner else (close, False)
            args = text[m.end() : close - 1 if closed else close]
            close = found[0] if closed else close
        else:
            args = text[opener + 1 : close - 1 if closed else close]
        name: str | None = None
        description: tuple[str, bool] | None = None
        token = m.group(0)
        if language == "go" and token.startswith("NewTool"):
            first = _literal(args, 0)
            name = first[0] if first else None
            description = _keyed(args, "WithDescription")
        elif token.startswith(".name"):  # a Java builder: .name("x")...description("y")
            first = _literal(args, 0)
            name = first[0] if first else None
            chain = text[close : close + 4000]
            chain = chain[: chain.find(".build(")] if ".build(" in chain else chain
            description = _keyed(chain, "description")
        elif language == "csharp":
            # [McpServerTool(...)] and the attribute lists around it: [Description("...")]
            block_end = close
            while closed and (nxt := re.match(r"\s*\[", text[block_end : block_end + 200])):
                more = brackets.closing(text, block_end + nxt.end() - 1)
                if more is None:
                    break
                block_end, closed = more
            block = text[m.start() : block_end]
            own = re.match(r"\[\s*McpServerTool\s*\(", text[m.start() : close])
            own_args = ""
            if own:
                own_found = brackets.closing(text, m.start() + own.end() - 1)
                own_end = own_found[0] if own_found else close
                own_args = text[m.start() + own.end() : own_end - 1]
            named = _keyed(own_args, "Name")
            name = named[0] if named and named[1] else _declared_name(text, block_end)
            description = _keyed(block, "Description")
        elif token.startswith("#["):  # Rust: /// doc comments, then #[tool(...)] fn name
            named = _keyed(args, "name")
            name = named[0] if named and named[1] else _declared_name(text, close)
            description = _keyed(args, "description")
            if description is None:
                window = text[max(0, m.start() - _DECLARATION_WINDOW) : m.start()]
                above = window.rstrip(" \t").split("\n")
                doc: list[str] = []
                for line in reversed(above[:-1] if above and not above[-1] else above):
                    if not line.strip().startswith("///"):
                        break
                    doc.insert(0, line.strip()[3:].strip())
                description = ("\n".join(doc), True) if doc else None
        else:
            named = _keyed(args, "name") or _keyed(args, "Name")
            positional = _literal(args, 0)
            if named and named[1]:
                name = named[0]
            elif positional:
                name = positional[0]
            elif token.startswith("@"):
                name = _declared_name(text, close)
            description = _keyed(args, "description") or _keyed(args, "Description")
            if description is None and positional:  # Tool("name", "description", ...)
                comma = re.match(r'\s*(?:"""(?:.|\n)*?"""|"(?:[^"\\\n]|\\.)*")\s*,', args)
                description = _literal(args, comma.end()) if comma else None
        if not name:  # a constant or a call: the tool is still checked, under where it is
            name = f"at line {text.count(chr(10), 0, m.start()) + 1}"
        read, full = description or ("", True)
        tools.setdefault(name, (read, full and closed))
    return tools, True


def _mcp_tools(text: str, language: str) -> tuple[list[tuple[str, str, bool]], bool]:
    """(name, description, whether the description was read in full) for each declared tool,
    and whether every declaration in the file was read."""
    if language not in ("python", "javascript"):
        found, every = _other_tools(text, language)
        for m in _NAME_DESCRIPTION.finditer(text):
            found.setdefault(m.group("name"), (m.group("desc"), True))
        return sorted((n, d, full) for n, (d, full) in found.items()), every
    tools: dict[str, str] = {}
    if language == "python":
        for m in _PY_TOOL.finditer(text):
            args = m.group("args") or ""
            described = _DESCRIPTION.search(args)
            literal = _LITERAL_NAME.search(args)
            name = literal.group("n") if literal else m.group("name")
            tools[name] = (described.group("d") if described else "") or (m.group("doc") or "")
    else:
        for m in _JS_TOOL.finditer(text):
            body = m.group("body") or ""
            described = _DESCRIPTION.search(body)
            tools[m.group("name")] = m.group("desc") or (described.group("d") if described else "")
    for m in _NAME_DESCRIPTION.finditer(text):
        tools.setdefault(m.group("name"), m.group("desc"))
    return sorted((n, d, True) for n, d in tools.items()), True


def _mcp_client(view: ArtifactView, ctx: Context) -> Inspection:
    """Code that calls MCP servers: recorded, with how it reaches them.

    What the servers it calls can do is checked on those servers and in the client
    configuration (mcp.server.*); the client's own code goes to SkillSpector and static analysis.
    """
    text = read_text(view, 4 << 20)
    other = _other_language(name_of(view.ref))
    language = other or ("python" if name_of(view.ref).endswith(".py") else "javascript")
    if other:
        is_client = _other_mcp_role(other, text) == "client"
    else:
        is_client = (
            _python_mcp_role(text) == "client"
            if language == "python"
            else bool(_MCP_CLIENT_JS.search(text)) and not _MCP_JS_MENTION.search(text)
        )
    if not is_client:
        return Inspection(kind="unclassified")
    transports = sorted(name for name, regex in _TRANSPORTS.items() if regex.search(text))
    return Inspection(
        kind="agent.mcp-client",
        metadata={"mcpClient": {"language": language, "transports": transports}},
    )


def _mcp_server(view: ArtifactView, ctx: Context) -> Inspection:
    text = read_text(view, 4 << 20)
    other = _other_language(name_of(view.ref))
    language = other or ("python" if name_of(view.ref).endswith(".py") else "javascript")
    if other:
        is_server = _other_mcp_role(other, text) == "server"
    elif language == "python":
        is_server = _python_mcp_role(text) == "server"
    else:
        is_server = bool(_MCP_JS_MENTION.search(text))
    mentioned = language == "javascript" and not _MCP_JS.search(text)
    if not is_server:
        return Inspection(kind="unclassified")
    tools, every = _mcp_tools(text, language)
    for name, description, complete in tools:
        if description:
            check_prompt(ctx, view, description, locator=f"tool {name}")
        if not complete:
            ctx.recorder.not_assessed(
                ("agent.prompt.injection", "agent.prompt.hidden-characters"),
                Subject.of_artifact(view.ref, locator=f"tool {name}"),
                tool=TOOL,
                reason="the tool's description is built from something other than string "
                "literals (a constant or a call), or its declaration does not close within "
                f"{_DECLARATION_WINDOW >> 10} KiB: part of the text the model reads was not seen",
            )
    if not every:
        ctx.recorder.not_assessed(
            ("agent.prompt.injection", "agent.prompt.hidden-characters"),
            Subject.of_artifact(view.ref, locator="tools"),
            tool=TOOL,
            reason=f"more than {_DECLARATION_LIMIT:,} tool declarations: the descriptions past "
            "them were not read",
        )
    found = []
    # A server's own tests and tooling spawn processes and write files to exercise it; what they
    # do is recorded like the server's, with the context, for the policy to weigh.
    test_path = bool(TEST_PATH.search(full_path(view.ref)))
    for capability, (severity, patterns) in _CAPABILITIES.items():
        match = patterns[language].search(text)
        named = sorted(n for n, _, _ in tools if _TOOL_NAME_CAPABILITY[capability].search(n))
        if match is None and not named:
            ctx.recorder.passed("mcp.server.capability")
            continue
        found.append(capability)
        evidence: dict[str, object]
        if match is not None:
            line_no = text.count("\n", 0, match.start()) + 1
            line_start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            evidence = {"code": text[line_start : end if end >= 0 else None].strip()[:300]}
            locator = f"line {line_no}"
        else:
            # The code is elsewhere (a helper module); the tool names still say what it does.
            evidence, locator = {"toolNames": named[:20]}, "tool names"
        detail: dict[str, object] = {"capability": capability, "evidence": evidence}
        attributes = {"capability": capability, "language": language}
        if test_path:  # where it is, for the policy: never a lower severity here
            detail["context"] = attributes["context"] = TEST_CONTEXT
        if mentioned:  # names the server SDK without importing it
            detail["mcpEvidence"] = attributes["mcpEvidence"] = "mention"
        if third_party(view.ref):
            detail["origin"] = attributes["origin"] = THIRD_PARTY_ORIGIN
        ctx.recorder.fail(
            "mcp.server.capability",
            Subject.of_artifact(view.ref, locator=locator),
            tool=TOOL,
            detail=detail,
            attributes=attributes,
            severity=severity,
            discriminator=capability,
        )
    summary = {"language": language, "tools": [n for n, _, _ in tools], "capabilities": found}
    return Inspection(kind="agent.mcp-server", metadata={"mcpServer": summary})


# --- dispatch -----------------------------------------------------------------------------------


def _in_skill(view: ArtifactView, path: str) -> bool:
    """A file in an agent skill: under ``skills/<name>/`` where that folder holds a SKILL.md (an
    application's own ``skills`` package is not one), or anywhere under ``.claude/skills/``."""
    parts = path.strip("/").split("/")
    at = [i for i, part in enumerate(parts[:-2]) if part == "skills"]
    if not at:
        return False
    i = at[-1]
    if i > 0 and parts[i - 1] == ".claude":
        return True
    below = len(parts) - (i + 3)  # folders between the skill's folder and the file
    return view.resolve("../" * below + "SKILL.md") is not None


def _dispatch(view: ArtifactView) -> Callable[[ArtifactView, Context], Inspection] | None:
    name = name_of(view.ref)
    lowered = name.lower()
    path = f"/{full_path(view.ref)}"
    if lowered in _MCP_CONFIG_NAMES or (
        lowered.endswith(".json") and "mcp" in lowered and "/." in path
    ):
        return _mcp_config
    if (
        path.endswith(("/.claude/settings.json", "/.claude/settings.local.json"))
        or lowered == "managed-settings.json"
    ):
        return _settings
    if name == "SKILL.md":
        return _markdown_agent_file("agent.skill")
    if lowered.endswith(".md") and "/.claude/commands/" in path:
        return _markdown_agent_file("agent.command")
    if lowered.endswith(".md") and "/.claude/agents/" in path:
        return _markdown_agent_file("agent.subagent")
    if (
        lowered in _INSTRUCTION_NAMES
        or (lowered.endswith((".mdc", ".md")) and "/.cursor/rules/" in path)
        or lowered.endswith(".instructions.md")
    ):
        return _prompt_text("agent.instructions")
    if (
        _SYSTEM_PROMPT.search(lowered)
        and lowered.endswith((".txt", ".md", ".j2", ".jinja", ".prompt", ".tmpl"))
    ) or lowered.endswith((".prompt", ".prompty")):
        return _prompt_text("agent.system-prompt")
    if lowered.endswith(_SCRIPT_EXTENSIONS) and (
        "/.claude/hooks/" in path
        or _in_skill(view, path)
        or ("/hooks/" in path and "/.claude/" in path)
    ):
        return _script
    if _other_language(lowered) or lowered.endswith(_MCP_SOURCE):
        # Only the head here: detection stays cheap. A larger file is searched whole by the
        # source handler (mcp_in_source).
        head = view.head(_HEAD).decode("utf-8", "replace")
        role = _mcp_role(lowered, lambda pattern: pattern.search(head) is not None)
        if role == "server":
            return _mcp_server
        if role == "client":
            return _mcp_client
    return None


class AgentHandler:
    name = "agents"
    version = "1"
    kinds = frozenset(
        {
            "agent.mcp-config",
            "agent.settings",
            "agent.skill",
            "agent.command",
            "agent.subagent",
            "agent.instructions",
            "agent.system-prompt",
            "agent.script",
            "agent.mcp-server",
            "agent.mcp-client",
        }
    )

    def detect(self, artifact: ArtifactView) -> Detection | None:
        return Detection("agent", 70) if _dispatch(artifact) else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        handle = _dispatch(artifact)
        assert handle is not None  # noqa: S101 - only called after detect()
        try:
            return handle(artifact, ctx)
        except TooLarge as exc:
            unreadable(ctx, artifact, TOOL, ("agent.", "mcp."), str(exc))
            return Inspection(kind="unclassified", metadata={"agents": {"skipped": str(exc)}})
        except (ValueError, UnicodeDecodeError) as exc:
            unreadable(ctx, artifact, TOOL, ("agent.", "mcp."), f"unreadable: {exc}")
            return Inspection(
                kind="unclassified", metadata={"agents": {"unreadable": str(exc)[:200]}}
            )


def handlers() -> Iterable[AgentHandler]:
    return (AgentHandler(),)
