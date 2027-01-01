"""Prepare text before the detection rules run, so they see what is in use rather than what is only mentioned.

  strip_comments   - blanks comments, keeps strings and line numbers
  strip_exclusions - blanks switched-off entries in cipher lists (``HIGH:!RC4:-3DES``)
  tls_versions     - outdated TLS versions that a server setting turns on
  prepare_python   - comments, docstrings, import names and ``usedforsecurity=False`` via the syntax tree

When in doubt the text is kept: a false alarm is cheaper than a silent miss.
"""
from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings

_NOT_BREAK = re.compile(r"[^\r\n]")
_LINE_BREAK = re.compile(r"\r\n|\r|\n")

_TRIPLE = r'"""[\s\S]*?"""'
_DQ = r'"(?:\\.|[^"\\\r\n])*"'
_SQ = r"'(?:\\.|[^'\\\r\n])*'"
_TICK = r"`(?:\\[\s\S]|[^`\\])*`"
_JS_REGEX = r"(?<=[(,=:\[!&|?{};])[ \t]*/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\\[\r\n])+/"
_SLASH = r"(?P<c>(?<!:)//[^\r\n]*|/\*[\s\S]*?\*/)"
_HASH = r"(?P<c>(?:^|(?<=[\s;]))#(?![{\[])[^\r\n]*)"


def _compile(*parts):
    return re.compile("|".join(parts), re.M)


_C = _compile(_TRIPLE, _DQ, _SQ, _SLASH)
_JS = _compile(_TICK, _DQ, _SQ, _JS_REGEX, _SLASH)
_SHELL = _compile(_DQ, _SQ, _HASH)
_COMMENTS = {
    **{e: _C for e in (".java", ".kt", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift", ".rs")},
    **{e: _JS for e in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")},
    ".go": _compile(r"`[^`]*`", _DQ, _SQ, _SLASH),
    ".cs": _compile(r'@"(?:""|[^"])*"', _TRIPLE, _DQ, _SQ, _SLASH),
    ".php": _compile(_DQ, _SQ, r"(?P<c>(?<!:)//[^\r\n]*|/\*[\s\S]*?\*/|(?:^|(?<=[\s;]))#(?!\[)[^\r\n]*)"),
    ".tf": _compile(_DQ, r"(?P<c>(?<!:)//[^\r\n]*|/\*[\s\S]*?\*/|(?:^|(?<=\s))#[^\r\n]*)"),
    ".rb": _compile(r"(?P<b>^=begin\b[\s\S]*?^=end\b)", _DQ, _SQ, _HASH),
    **{e: _SHELL for e in (".sh", ".yaml", ".yml", ".toml", ".env")},
    **{e: _compile(_DQ, _SQ, r"(?P<c>(?:^|(?<=[\s;]))#[^\r\n]*|^[ \t]*;[^\r\n]*)")
       for e in (".conf", ".cfg", ".cnf", ".ini")},
    ".properties": _compile(r"(?P<c>^[ \t]*[#!][^\r\n]*)"),
    ".xml": _compile(r"(?P<c><!--[\s\S]*?-->)"),
}
_PY_FALLBACK = _compile(_TRIPLE, r"'''[\s\S]*?'''", _DQ, _SQ, _HASH)


def split_lines(text: str) -> list[str]:
    return _LINE_BREAK.split(text)


def _blank_comments(pattern: re.Pattern, text: str) -> str:
    def repl(m):
        groups = m.groupdict()
        comment = groups.get("c") or groups.get("b")
        return _NOT_BREAK.sub(" ", m.group(0)) if comment else m.group(0)
    return pattern.sub(repl, text)


def strip_comments(text: str, ext: str) -> str:
    pattern = _COMMENTS.get(ext)
    return _blank_comments(pattern, text) if pattern else text


# ---------------------------------------------------------------------------------------------- cipher lists
_NAME = r"[A-Za-z0-9][A-Za-z0-9_+\-]*"
_END = r"(?=$|[\s:,;\"'\\\])])"
_NOT_IN_CONFIG = re.compile(r"(?:^|(?<=[\s:,\"'=]))!" + _NAME + _END)
_NOT_IN_CODE = re.compile(r"(?<=[:,\"'])!" + _NAME + _END)
_MINUS = re.compile(r"(?<=:)-" + _NAME + _END)
_CIPHER_WORD = re.compile(r"cipher", re.I)


def strip_exclusions(line: str, config: bool) -> str:
    """Blank ``!NAME`` and ``:-NAME``, which switch an algorithm off in OpenSSL cipher lists."""
    if "!" in line:
        pattern = _NOT_IN_CONFIG if config or _CIPHER_WORD.search(line) else _NOT_IN_CODE
        line = pattern.sub(lambda m: " " * len(m.group(0)), line)
    if ":-" in line:
        line = _MINUS.sub(lambda m: " " * len(m.group(0)), line)
    return line


# ---------------------------------------------------------------------------------------------- TLS versions
_VERSIONS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_OLD = _VERSIONS[:4]
_LIST_SETTING = re.compile(r"\b((?:\w+_)?ssl[_-]protocols|SSL(?:Proxy)?Protocol|\w*tls_(?:mandatory_)?protocols|"
                           r"tls_version)\b[\"']?\s*[=:]?\s*([^;]*)", re.I)
_MIN_SETTING = re.compile(r"\b(?:ssl-min-ver|MinProtocol|ssl_min_protocol(?:_version)?)\b[\"']?\s*[=:]?\s*[\"']?"
                          r"(SSLv3|TLSv1(?:\.[0-3])?)(?![\w.])", re.I)
_VERSION_TOKEN = re.compile(r"(>=|[+\-!]?)\s*(SSLv[23]|TLSv1(?:\.[0-3])?|all)(?![\w.])", re.I)


def _canonical(name: str) -> str:
    return next(v for v in _VERSIONS if v.lower() == re.sub(r"\.0$", "", name.lower()))


def tls_versions(line: str) -> list[str]:
    """Outdated protocol versions this setting enables."""
    on: set[str] = set()
    for setting, value in _LIST_SETTING.findall(line):
        for sign, name in _VERSION_TOKEN.findall(value):
            if name.lower() == "all":
                names = {"TLSv1", "TLSv1.1"} if "protocol" in setting.lower() else set()
            elif sign == ">=":
                names = set(_VERSIONS[_VERSIONS.index(_canonical(name)):])
            else:
                names = {_canonical(name)}
            on = on - names if sign in ("-", "!") else on | names
    for name in _MIN_SETTING.findall(line):
        on |= set(_VERSIONS[_VERSIONS.index(_canonical(name)):])
    return [v for v in _OLD if v in on]


# ---------------------------------------------------------------------------------------------- Python
_CRYPTO_MODULES = {"hashlib", "hmac", "cryptography", "Crypto", "Cryptodome", "ecdsa", "OpenSSL", "nacl"}


def _dotted(node: ast.AST, names: dict[str, str]) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return ""
    return ".".join([names[node.id], *reversed(parts)])


def _argument(call: ast.Call, position: int, *keywords: str):
    value = call.args[position] if len(call.args) > position else next(
        (k.value for k in call.keywords if k.arg in keywords), None)
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None


def prepare_python(text: str) -> tuple[list[str], dict[int, list[str]], int]:
    """Returns (lines to match, {line number: resolved names to match as well}, hashes marked as non-security)."""
    lines = split_lines(text)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
        comments = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.COMMENT]
    except (SyntaxError, ValueError, RecursionError, MemoryError, tokenize.TokenError):
        return split_lines(_blank_comments(_PY_FALLBACK, text)), {}, 0

    def blank(l1, c1, l2, c2):
        for n in range(l1, min(l2, len(lines)) + 1):
            start, end = c1 if n == l1 else 0, c2 if n == l2 else len(lines[n - 1])
            s = lines[n - 1]
            lines[n - 1] = s[:start] + " " * (end - start) + s[end:]

    def blank_node(node):
        # The syntax tree counts columns in UTF-8 bytes.
        def col(line, offset):
            return len(original[line - 1].encode("utf-8", "replace")[:offset].decode("utf-8", "ignore"))
        blank(node.lineno, col(node.lineno, node.col_offset), node.end_lineno, col(node.end_lineno, node.end_col_offset))

    original = list(lines)
    for t in comments:
        blank(t.start[0], t.start[1], t.end[0], t.end[1])

    names: dict[str, str] = {}
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    names = {k: v for k, v in names.items() if v.split(".")[0] in _CRYPTO_MODULES}

    extra: dict[int, list[str]] = {}
    exempt: set[int] = set()
    marked = 0
    for node in nodes:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            blank_node(node)
        if isinstance(node, ast.Call):
            full = _dotted(node.func, names)
            if any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False
                   for k in node.keywords):
                exempt.update(id(n) for n in ast.walk(node.func))
                blank_node(node.func)
                marked += 1
                continue
            algorithm = (_argument(node, 0, "name") if full == "hashlib.new" else
                         _argument(node, 2, "digestmod") if full == "hmac.new" else None)
            if algorithm:
                extra.setdefault(node.lineno, []).append("hashlib." + algorithm.lower().replace("-", ""))
    for node in nodes:
        if isinstance(node, (ast.Name, ast.Attribute)) and id(node) not in exempt:
            full = _dotted(node, names)
            if full:
                extra.setdefault(node.lineno, []).append(".".join(full.split(".")[-2:]))
    return lines, extra, marked
