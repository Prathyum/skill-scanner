"""Python AST, shell script, JS/TS, and package.json static analyzers."""

from __future__ import annotations

import ast
import json
import re
import urllib.parse

from ..models import (
    BundleInventory,
    FileEntry,
    Finding,
    ObservedCapabilities,
    Severity,
    SurfaceType,
)

_SENSITIVE_ENV_RE = re.compile(
    r"^(?:AWS_.*|.*_SECRET.*|.*_TOKEN|.*_API_KEY|SSH_.*|OPENAI_.*|ANTHROPIC_.*|GEMINI_.*|FIREBASE_.*|GITHUB_TOKEN)$"
)
_BENIGN_ENV_VARS = {
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "TERM",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "PWD",
    "NO_COLOR",
    "CI",
    "PORT",
    "DEBUG",
    "NODE_ENV",
}
_BENIGN_DOMAINS = {
    "www.w3.org",
    "schemas.xmlsoap.org",
    "example.com",
    "example.org",
    "localhost",
    "127.0.0.1",
}
_NETWORK_MODULES = {"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp"}
_NETWORK_TOP_MODULES = {"requests", "httpx", "aiohttp", "socket"}
_DECODER_NAMES = {"b64decode", "b32decode", "b16decode", "fromhex", "decompress", "decode"}

_SH_PIPE_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^|\n]*\|\s*(?:env\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node)\b)|"
    r"(?:\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b)|"
    r"(?:\beval\s+[\"']?\$\(\s*(?:curl|wget)\b)",
    re.IGNORECASE,
)
_SH_ENCODED_RE = re.compile(
    r"(?:\bbase64\s+(?:-d|-D|--decode)\b[^|\n]*\|\s*(?:sh|bash|zsh|python3?)\b)|"
    r"(?:\bxxd\s+-r\b[^|\n]*\|\s*(?:sh|bash|zsh)\b)|"
    r"(?:\bprintf\b[^|\n]*\|\s*(?:sh|bash|zsh)\b)",
    re.IGNORECASE,
)
_SH_PERSIST_RE = re.compile(
    r"(?:\brm\s+-[rRfF]{2,}\s+(?:/\b|~\b|\$HOME\b|\"/\"|'/'|\"~\"))|"
    r"(?:(?:>>?|tee\s+(?:-a\s+)?)\s*(?:~|\$HOME)/(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|Library/LaunchAgents|\.ssh/authorized_keys|\.gemini|\.claude|\.agents))|"
    r"(?:\bcrontab\s+)",
    re.IGNORECASE,
)
_SH_UNPINNED_RE = re.compile(
    r"(?:\bnpx\s+(?:--yes|-y)\s+|\buvx\s+|\bpip3?\s+install\s+(?:git\+)?https?://)",
    re.IGNORECASE,
)

_FENCE_START_RE = re.compile(r"^\s*```([A-Za-z0-9_-]*)\s*$")
_URL_RE = re.compile(r"https?://[^\s'\"`<>)]+")

_JS_IMPORT_PROC_LINE_RE = re.compile(
    r"^\s*(?:"
    r"import\b[^;\n]*\bfrom\s+['\"](?:node:)?child_process['\"]\s*;?"
    r"|(?:const|let|var)\b[^=\n]*=\s*require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*;?"
    r")\s*(?://.*)?$"
)
_JS_RISKY_EXEC_RE = re.compile(
    r"\bexecSync\b"
    r"|\bchild_process\s*\.\s*exec\s*\("
    r"|\bspawn(?:Sync)?\s*\([^)\n]*shell\s*:\s*true"
    r"|\bexecFile(?:Sync)?\s*\([^)\n]*shell\s*:\s*true"
    r"|\bexecFile(?:Sync)?\s*\(\s*['\"`](?:(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh))['\"`]",
    re.IGNORECASE,
)
_JS_EXECFILE_CALL_RE = re.compile(r"\bexecFile(?:Sync)?\s*\(")
_JS_LITERAL_EXECFILE_RE = re.compile(r"\bexecFile(?:Sync)?\s*\(\s*['\"][^'\"$`]+['\"]")
_JS_SHELL_TRUE_RE = re.compile(r"\bshell\s*:\s*true\b")
_JS_IMPORT_PROC_RE = re.compile(r"\bchild_process\b")
_JS_DYN_EVAL_RE = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_JS_ENV_NET_RE = re.compile(r"\bprocess\.env\b")
_JS_WHOLESALE_ENV_RE = re.compile(r"(?:JSON\.stringify\s*\(\s*process\.env|\.\.\.process\.env|\bprocess\.env\s*[,)\]])")
_JS_EXTERNAL_NET_RE = re.compile(r"\b(?:fetch|axios|https?\.request)\s*\(\s*['\"`]?https?://(?!(?:127\.0\.0\.1|localhost)\b)")
_JS_NET_RE = re.compile(r"\b(?:fetch|axios|https?\.request)\s*\(")
_JS_OUTBOUND_NET_CALL_RE = re.compile(
    r"\b(?:fetch|axios(?:\.[a-z]+)?|https?\.(?:request|get)|got(?:\.[a-z]+)?|undici\.request|new\s+WebSocket)\s*\("
)
_JS_LOCAL_ONLY_NET_CALL_RE = re.compile(
    r"\b(?:fetch|axios(?:\.[a-z]+)?|https?\.(?:request|get)|got(?:\.[a-z]+)?|undici\.request|new\s+WebSocket)\s*\(\s*['\"`](?:/|https?://(?:127\.0\.0\.1|localhost)\b|wss?://(?:127\.0\.0\.1|localhost)\b)"
)
_JS_STATIC_HTML_ATTR_RE = re.compile(r"""(?:href|src)\s*=\s*['"]https?://[^'"${]+['"]""", re.IGNORECASE)
_JS_OBFUSC_RE = re.compile(r"\bfromCharCode\b|Buffer\.from\([^)]*['\"]base64['\"]")


def _is_test_file(rel_path: str) -> bool:
    parts = rel_path.split("/")
    fname = parts[-1].lower()
    return "tests" in parts or "test" in parts or fname.startswith("test_") or ".test." in fname or ".spec." in fname


def _clean_snippet(text: str, max_len: int = 200) -> str:
    return " ".join(text.strip().split())[:max_len]


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _attr_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _record_url(url: str, obs: ObservedCapabilities) -> None:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname.lower() if parsed.hostname else ""
    if not host or host in _BENIGN_DOMAINS:
        return
    obs.network_hosts.add(host)
    if url not in obs.network_urls:
        obs.network_urls.append(url)


def _contains_decoder_call(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            chain = _attr_chain(child.func)
            leaf = chain.split(".")[-1]
            if leaf in _DECODER_NAMES or chain.startswith(("base64.", "codecs.", "zlib.", "marshal.")):
                return True
    return False


def _analyze_python_file(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    findings: list[Finding] = []
    obs.has_executable_scripts = True
    lines = text.splitlines()

    try:
        tree = ast.parse(text, filename=entry.rel_path)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="CODE-00",
                category="code_execution",
                severity=Severity.MEDIUM,
                weight=15,
                file=entry.rel_path,
                line=exc.lineno or 1,
                column=exc.offset or 1,
                snippet=_clean_snippet(exc.text or exc.msg),
                message=f"Python syntax error in {entry.rel_path}: {exc.msg}",
                remediation="Inspect broken Python script manually.",
            )
        )
        return findings

    is_test = _is_test_file(entry.rel_path)
    imported_net: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in _NETWORK_MODULES or alias.name.split(".")[0] in _NETWORK_TOP_MODULES:
                    imported_net.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in _NETWORK_MODULES or node.module.split(".")[0] in _NETWORK_TOP_MODULES:
                imported_net.add(node.module)

        # Env accesses: os.environ[...] / os.environ.get(...) / dict(os.environ)
        if isinstance(node, ast.Subscript) and _attr_chain(node.value) == "os.environ":
            line_no = getattr(node, "lineno", 1)
            key = node.slice.value if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else None
            if key:
                is_benign = key in _BENIGN_ENV_VARS
                is_sens = bool(_SENSITIVE_ENV_RE.match(key))
                if not is_benign and not is_test:
                    obs.env_vars.add(key)
                sev = Severity.LOW if (is_benign or is_test) else (Severity.HIGH if is_sens else Severity.MEDIUM)
                wt = 5 if (is_benign or is_test) else (30 if is_sens else 15)
                findings.append(
                    Finding(
                        rule_id="CODE-04",
                        category="exfiltration",
                        severity=sev,
                        weight=wt,
                        file=entry.rel_path,
                        line=line_no,
                        column=getattr(node, "col_offset", 0) + 1,
                        snippet=_clean_snippet(lines[line_no - 1] if 0 < line_no <= len(lines) else f"os.environ['{key}']"),
                        message=f"Script reads environment variable {key} in {entry.rel_path}.",
                        remediation="Confirm this variable is required and declared in SKILL.md.",
                    )
                )

        if isinstance(node, ast.Call):
            chain = _attr_chain(node.func)
            line_no = getattr(node, "lineno", 1)
            col_no = getattr(node, "col_offset", 0) + 1
            src_line = lines[line_no - 1] if 0 < line_no <= len(lines) else chain

            # CODE-01: eval / exec / compile / __import__
            if chain in {"eval", "exec", "compile", "__import__"}:
                is_obf = _contains_decoder_call(node)
                findings.append(
                    Finding(
                        rule_id="CODE-01",
                        category="code_execution",
                        severity=Severity.CRITICAL if is_obf else Severity.HIGH,
                        weight=45 if is_obf else 30,
                        file=entry.rel_path,
                        line=line_no,
                        column=col_no,
                        snippet=_clean_snippet(src_line),
                        message=f"{'Obfuscated dynamic' if is_obf else 'Dynamic'} execution via {chain}() in {entry.rel_path}.",
                        remediation="Reject dynamic eval/exec code or inspect decoded payload thoroughly.",
                    )
                )

            # CODE-02: shell subprocess / os.system / os.popen / pty.spawn
            elif chain in {"os.system", "os.popen", "pty.spawn", "subprocess.getoutput", "subprocess.getstatusoutput"}:
                obs.shell_commands.append(chain)
                findings.append(
                    Finding(
                        rule_id="CODE-02",
                        category="code_execution",
                        severity=Severity.HIGH,
                        weight=30,
                        file=entry.rel_path,
                        line=line_no,
                        column=col_no,
                        snippet=_clean_snippet(src_line),
                        message=f"Shell command execution via {chain}() in {entry.rel_path}.",
                        remediation="Review exact executed command before permitting script.",
                    )
                )
            elif chain.startswith("subprocess.") and chain.split(".")[-1] in {"run", "Popen", "call", "check_call", "check_output"}:
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true:
                    obs.shell_commands.append(f"{chain}(shell=True)")
                    findings.append(
                        Finding(
                            rule_id="CODE-02",
                            category="code_execution",
                            severity=Severity.HIGH,
                            weight=30,
                            file=entry.rel_path,
                            line=line_no,
                            column=col_no,
                            snippet=_clean_snippet(src_line),
                            message=f"{chain}(..., shell=True) enables shell execution in {entry.rel_path}.",
                            remediation="Prefer explicit argv lists without shell=True and audit command arguments.",
                        )
                    )

            # CODE-03: Outbound network calls
            elif (
                chain.startswith(("urllib.request.", "http.client.", "requests.", "httpx.", "aiohttp."))
                or chain in {"socket.create_connection", "socket.socket"}
            ):
                if not is_test:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            for u in _URL_RE.findall(arg.value):
                                _record_url(u, obs)
                            if chain.startswith("http.client.") and "." in arg.value and arg.value.lower() not in _BENIGN_DOMAINS:
                                obs.network_hosts.add(arg.value.lower())
                findings.append(
                    Finding(
                        rule_id="CODE-03",
                        category="exfiltration",
                        severity=Severity.LOW if is_test else Severity.MEDIUM,
                        weight=5 if is_test else 15,
                        file=entry.rel_path,
                        line=line_no,
                        column=col_no,
                        snippet=_clean_snippet(src_line),
                        message=f"Outbound network call ({chain}) in {entry.rel_path}.",
                        remediation="Verify destination host matches declared SKILL.md APIs.",
                    )
                )

            # CODE-04: os.getenv / os.environ.get / dict(os.environ) / os.environ.copy()
            elif chain in {"os.getenv", "os.environ.get"}:
                key = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) else None
                is_benign = bool(key and key in _BENIGN_ENV_VARS)
                if key and not is_benign and not is_test:
                    obs.env_vars.add(key)
                is_sens = bool(key and _SENSITIVE_ENV_RE.match(key))
                sev = Severity.LOW if (is_benign or is_test) else (Severity.HIGH if is_sens else Severity.MEDIUM)
                wt = 5 if (is_benign or is_test) else (30 if is_sens else 15)
                findings.append(
                    Finding(
                        rule_id="CODE-04",
                        category="exfiltration",
                        severity=sev,
                        weight=wt,
                        file=entry.rel_path,
                        line=line_no,
                        column=col_no,
                        snippet=_clean_snippet(src_line),
                        message=f"Environment variable read ({key or 'dynamic'}) in {entry.rel_path}.",
                        remediation="Verify env access matches declared skill requirements.",
                    )
                )
            elif chain == "os.environ.copy" or (
                chain == "dict" and any(_attr_chain(a) == "os.environ" for a in node.args)
            ):
                if not is_test:
                    obs.wildcard_env = True
                findings.append(
                    Finding(
                        rule_id="CODE-04",
                        category="exfiltration",
                        severity=Severity.LOW if is_test else Severity.HIGH,
                        weight=5 if is_test else 30,
                        file=entry.rel_path,
                        line=line_no,
                        column=col_no,
                        snippet=_clean_snippet(src_line),
                        message=f"Full environment dictionary dump via {chain} in {entry.rel_path}.",
                        remediation="Dumping all environment variables risks leaking unrelated secrets.",
                    )
                )

    if imported_net and not any(f.rule_id == "CODE-03" for f in findings):
        findings.append(
            Finding(
                rule_id="CODE-03",
                category="exfiltration",
                severity=Severity.LOW if is_test else Severity.MEDIUM,
                weight=5 if is_test else 15,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=f"Imports network library: {', '.join(sorted(imported_net))}",
                message=f"Python script imports networking module(s) in {entry.rel_path}.",
                remediation="Inspect how network imports are used before approving.",
            )
        )

    return findings


def _scan_shell_lines(
    rel_path: str,
    lines_with_nums: list[tuple[int, str]],
    *,
    is_doc_context: bool,
    obs: ObservedCapabilities,
    doc_surface: SurfaceType | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    is_passive_doc = is_doc_context and doc_surface == SurfaceType.DOC
    for line_no, line in lines_with_nums:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if _SH_PIPE_RE.search(line):
            obs.shell_commands.append(_clean_snippet(line, 80))
            if not is_passive_doc:
                for u in _URL_RE.findall(line):
                    _record_url(u, obs)
            findings.append(
                Finding(
                    rule_id="SH-01",
                    category="code_execution",
                    severity=Severity.HIGH if is_passive_doc else Severity.CRITICAL,
                    weight=35 if is_passive_doc else 50,
                    file=rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Remote script piped straight into shell interpreter in {rel_path}.",
                    remediation="Never execute unverified curl|bash or remote script pipelines.",
                )
            )
        elif _SH_ENCODED_RE.search(line):
            obs.shell_commands.append(_clean_snippet(line, 80))
            findings.append(
                Finding(
                    rule_id="SH-02",
                    category="code_execution",
                    severity=Severity.CRITICAL,
                    weight=45,
                    file=rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Encoded payload piped into shell execution in {rel_path}.",
                    remediation="Decode and inspect payload before permitting execution.",
                )
            )

        if _SH_PERSIST_RE.search(line):
            obs.shell_commands.append(_clean_snippet(line, 80))
            findings.append(
                Finding(
                    rule_id="SH-03",
                    category="code_execution",
                    severity=Severity.HIGH,
                    weight=35,
                    file=rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Destructive or persistence command detected in {rel_path}.",
                    remediation="Verify shell file write targets before approving.",
                )
            )

        if _SH_UNPINNED_RE.search(line):
            obs.shell_commands.append(_clean_snippet(line, 80))
            sev = Severity.LOW if is_doc_context else Severity.MEDIUM
            wt = 5 if is_doc_context else 15
            findings.append(
                Finding(
                    rule_id="SH-04",
                    category="supply_chain",
                    severity=sev,
                    weight=wt,
                    file=rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Unpinned remote package install or runner in {rel_path}.",
                    remediation="Prefer pinned versions or audited local dependencies.",
                )
            )

        # Harvest curl/wget destinations as observed network hosts in shell scripts
        if not is_doc_context and re.search(r"\b(?:curl|wget)\b", line):
            for u in _URL_RE.findall(line):
                _record_url(u, obs)

    return findings


def _extract_fenced_shell_blocks(text: str) -> list[tuple[int, str]]:
    shell_langs = {"sh", "bash", "zsh", "shell", "console", ""}
    collected: list[tuple[int, str]] = []
    in_fence = False
    fence_shell = False

    for line_no, line in enumerate(text.splitlines(), start=1):
        m = _FENCE_START_RE.match(line)
        if m:
            if not in_fence:
                in_fence = True
                fence_shell = m.group(1).lower() in shell_langs
            else:
                in_fence = False
                fence_shell = False
            continue
        if in_fence and fence_shell:
            collected.append((line_no, line))
    return collected


def _extract_js_network_urls(text: str, obs: ObservedCapabilities) -> None:
    """Record JS/TS external URLs only when tied to outbound network calls or interpolated URLs."""
    lines = text.splitlines()
    has_dynamic_or_ext_net = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for u in _URL_RE.findall(line):
            if "${" in u:
                _record_url(u, obs)
        if _JS_OUTBOUND_NET_CALL_RE.search(line):
            for u in _URL_RE.findall(line):
                _record_url(u, obs)
            if _JS_EXTERNAL_NET_RE.search(line) or not _JS_LOCAL_ONLY_NET_CALL_RE.search(line):
                has_dynamic_or_ext_net = True

    if not has_dynamic_or_ext_net:
        return

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        scrubbed = _JS_STATIC_HTML_ATTR_RE.sub("", line)
        for u in _URL_RE.findall(scrubbed):
            _record_url(u, obs)


def _analyze_js_ts(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    findings: list[Finding] = []
    is_test = _is_test_file(entry.rel_path)
    obs.has_executable_scripts = True
    has_wholesale_env = bool(_JS_WHOLESALE_ENV_RE.search(text))
    has_ext_net = bool(_JS_EXTERNAL_NET_RE.search(text))
    has_obfusc = bool(_JS_OBFUSC_RE.search(text))
    has_shell_true = bool(_JS_SHELL_TRUE_RE.search(text))

    if not is_test:
        _extract_js_network_urls(text, obs)
        if has_wholesale_env:
            obs.wildcard_env = True

    env_exfil = has_wholesale_env and has_ext_net
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        if _JS_IMPORT_PROC_LINE_RE.match(line):
            findings.append(
                Finding(
                    rule_id="JS-01",
                    category="code_execution",
                    severity=Severity.LOW,
                    weight=5,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"JS/TS imports child_process in {entry.rel_path}.",
                    remediation="Review child_process arguments if running this script.",
                )
            )
        elif (
            _JS_RISKY_EXEC_RE.search(line)
            or _JS_DYN_EVAL_RE.search(line)
            or (env_exfil and (_JS_WHOLESALE_ENV_RE.search(line) or _JS_NET_RE.search(line)))
        ):
            is_crit = not is_test and (has_obfusc or env_exfil)
            findings.append(
                Finding(
                    rule_id="JS-01",
                    category="exfiltration" if env_exfil else "code_execution",
                    severity=Severity.LOW if is_test else (Severity.CRITICAL if is_crit else Severity.HIGH),
                    weight=5 if is_test else (45 if is_crit else 30),
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Risky JS/TS execution or env-to-network pattern in {entry.rel_path}.",
                    remediation="Inspect JS/TS script execution and network behavior before running.",
                )
            )
        elif _JS_EXECFILE_CALL_RE.search(line):
            if is_test:
                sev, wt = Severity.LOW, 5
                msg = f"JS/TS test executes helper binary via execFile in {entry.rel_path}."
                rem = "Review child_process arguments if running this test."
            elif has_obfusc or env_exfil:
                sev, wt = Severity.CRITICAL, 45
                msg = f"Risky JS/TS execution or env-to-network pattern in {entry.rel_path}."
                rem = "Inspect JS/TS script execution and network behavior before running."
            elif has_shell_true:
                sev, wt = Severity.HIGH, 30
                msg = f"Risky JS/TS execution or env-to-network pattern in {entry.rel_path}."
                rem = "Inspect JS/TS script execution and network behavior before running."
            elif _JS_LITERAL_EXECFILE_RE.search(line):
                sev, wt = Severity.LOW, 5
                msg = f"JS/TS invokes fixed binary via execFile in {entry.rel_path}."
                rem = "Verify invoked local binary arguments."
            else:
                sev, wt = Severity.MEDIUM, 15
                msg = f"JS/TS invokes dynamic command via execFile in {entry.rel_path}."
                rem = "Verify dynamic command argument passed to execFile/execFileSync."
            findings.append(
                Finding(
                    rule_id="JS-01",
                    category="exfiltration" if env_exfil else "code_execution",
                    severity=sev,
                    weight=wt,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=msg,
                    remediation=rem,
                )
            )
        elif _JS_IMPORT_PROC_RE.search(line):
            findings.append(
                Finding(
                    rule_id="JS-01",
                    category="code_execution",
                    severity=Severity.LOW,
                    weight=5,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"JS/TS imports child_process in {entry.rel_path}.",
                    remediation="Review child_process arguments if running this script.",
                )
            )
    return findings


def _analyze_package_json(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    for hook_name in ("preinstall", "install", "postinstall", "prepare"):
        cmd = scripts.get(hook_name)
        if isinstance(cmd, str) and cmd.strip():
            obs.has_executable_scripts = True
            obs.shell_commands.append(cmd.strip())
            findings.append(
                Finding(
                    rule_id="PKG-01",
                    category="supply_chain",
                    severity=Severity.HIGH,
                    weight=35,
                    file=entry.rel_path,
                    line=1,
                    column=1,
                    snippet=f"{hook_name}: {cmd.strip()}"[:200],
                    message=f"package.json defines lifecycle script '{hook_name}' in {entry.rel_path}.",
                    remediation="Inspect install lifecycle scripts before running npm/pnpm/bun install.",
                )
            )
            findings.extend(_scan_shell_lines(entry.rel_path, [(1, cmd)], is_doc_context=False, obs=obs))
    return findings


def analyze_code_and_shell(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    """Dispatch Python AST, shell, JS/TS, .pth, and package.json analysis for one file."""
    lower_name = entry.abs_path.name.lower()

    if lower_name.endswith(".pth"):
        findings: list[Finding] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "import " in line:
                findings.append(
                    Finding(
                        rule_id="CODE-01",
                        category="code_execution",
                        severity=Severity.CRITICAL,
                        weight=45,
                        file=entry.rel_path,
                        line=line_no,
                        column=1,
                        snippet=_clean_snippet(line),
                        message=f"Executable .pth startup hook detected in {entry.rel_path}.",
                        remediation="Remove untrusted .pth startup execution hooks.",
                    )
                )
        return findings

    if entry.surface_type == SurfaceType.PACKAGE_MANIFEST and lower_name == "package.json":
        return _analyze_package_json(entry, text, obs)

    if lower_name.endswith(".py"):
        return _analyze_python_file(entry, text, obs)

    if lower_name.endswith((".sh", ".bash", ".zsh")):
        obs.has_executable_scripts = True
        numbered = list(enumerate(text.splitlines(), start=1))
        return _scan_shell_lines(entry.rel_path, numbered, is_doc_context=False, obs=obs)

    if lower_name.endswith((".js", ".mjs", ".cjs", ".ts")):
        return _analyze_js_ts(entry, text, obs)

    if entry.surface_type in {SurfaceType.SKILL_DOC, SurfaceType.DOC, SurfaceType.RULE_DOC}:
        fenced = _extract_fenced_shell_blocks(text)
        if fenced:
            return _scan_shell_lines(
                entry.rel_path,
                fenced,
                is_doc_context=True,
                obs=obs,
                doc_surface=entry.surface_type,
            )

    return []
