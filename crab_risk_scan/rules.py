"""Trusted built-in rules. Each check receives text, never a running application."""
import ast
import codecs
import io
import re
import tokenize
import warnings
from dataclasses import dataclass


@dataclass(frozen=True)
class Hit:
    rule: str
    line: int
    severity: str
    message: str
    byte_offset: int | None = None
    end_byte_offset: int | None = None
    end_line: int | None = None


def _file_offsets(source):
    """Map ast's UTF-8 column offsets to the file's bytes for a non-UTF-8 coding declaration.

    Returns None when the offsets are already file bytes, else a function (line, col) -> int or None."""
    if not isinstance(source, bytes):
        return None
    try:
        encoding = codecs.lookup(tokenize.detect_encoding(io.BytesIO(source).readline)[0]).name
        if encoding in ("utf-8", "utf-8-sig"):
            return None
        lines = re.split(r"\r\n|\r|\n", source.decode(encoding))
    except (SyntaxError, LookupError, ValueError):
        return lambda line, col: None

    def convert(line, col):
        try:
            prefix = lines[line - 1].encode("utf-8")[:col].decode("utf-8")
            return len(prefix.encode(encoding))
        except (IndexError, ValueError):
            return None
    return convert


def python_tls(source):
    # Invalid escapes warn with the offending source text; warnings must not reach stderr.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    convert = _file_offsets(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if isinstance(owner, ast.Name) and owner.id == "ssl" and node.func.attr == "_create_unverified_context":
            start, end = node.col_offset, node.end_col_offset
            if convert:
                start = convert(node.lineno, start)
                end = convert(node.end_lineno, end) if start is not None else None
                if end is None:
                    start = None
            yield Hit("CRAB-PY-001", node.lineno, "medium",
                      "Review use of an unverified TLS context. Prefer ssl.create_default_context().",
                      start, end, node.end_lineno)


# Names added for #143, case-insensitively (ASCII only, so look-alikes such as the Kelvin sign do not match). A bare
# .dockerfile matches, like .Dockerfile.
_DOCKERFILE_NAME = re.compile(r"dockerfile(?:[._-].+)?|containerfile(?:\..+)?|.*\.dockerfile",
                              re.IGNORECASE | re.ASCII | re.DOTALL)
IGNORE_SUFFIXES = (".dockerignore", ".containerignore")
# A newly accepted spelling whose last extension names another language, data, document, media, archive, binary or
# editor/tool format is not a Dockerfile (compare engines.NOT_SHELL_SUFFIXES, #163). Names accepted before #143 keep
# matching. Template suffixes such as .j2 are not listed, for parity with Dockerfile.j2.
NOT_DOCKERFILE_SUFFIXES = frozenset({
    # Native checks and other code
    ".py", ".pyw", ".pyi", ".html", ".htm", ".sql", ".mojo", ".🔥",
    ".sh", ".bash", ".ksh", ".bats", ".zsh", ".fish", ".csh", ".tcsh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".go", ".rs", ".rb", ".pl", ".pm", ".php", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts",
    ".java", ".kt", ".kts", ".scala", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".swift", ".lua",
    ".r", ".tf", ".hcl", ".bicep",
    # Data and documents
    ".json", ".yaml", ".yml", ".toml", ".xml", ".ini", ".cfg", ".conf", ".lock", ".csv", ".tsv", ".md",
    ".markdown", ".rst", ".txt", ".adoc", ".css", ".scss", ".svg", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".diff", ".patch", ".map", ".parquet",
    # Media, archives and binaries
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp", ".tif", ".tiff", ".mp3", ".mp4", ".wav", ".mov",
    ".woff", ".woff2", ".ttf", ".otf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".tar", ".7z", ".rar",
    ".jar", ".whl", ".so", ".dll", ".exe", ".bin", ".o", ".a", ".class", ".pyc", ".wasm", ".dylib",
    ".sqlite", ".db", ".log",
    # Editor and tool files
    ".vim", ".el", ".bzl", ".rego", ".snippets", ".ipynb",
})


def is_dockerfile(path):
    """Whether a file name selects the native Dockerfile checks (#143). Name-based only; content is never read."""
    name = path.name
    suffix = name[name.rfind("."):].lower() if "." in name[1:] else ""
    if suffix in IGNORE_SUFFIXES:
        return False
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
        return True
    return _DOCKERFILE_NAME.fullmatch(name) is not None and suffix not in NOT_DOCKERFILE_SUFFIXES


USER_UNKNOWN = "dockerfile_user_unknown"
# A final stage without USER runs as its base image's user, which CRAB does not resolve. Unlike USER_UNKNOWN, it
# leaves the scope partial but is neither an error nor a coverage gap: every instruction was read.
USER_INHERITED = "dockerfile_user_inherited"
# Go's unicode.IsSpace: what BuildKit trims before and after the `#` of a parser directive.
GO_SPACE = ("\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
            "\u2028\u2029\u202f\u205f\u3000")
# Whitespace around '=' uses Go regexp's narrower \s, unlike the outer Unicode trim.
DIRECTIVE = re.compile(r"(escape|syntax|check)[\t\n\f\r ]*=[\t\n\f\r ]*", re.ASCII | re.IGNORECASE)


def inspect_dockerfile(source):
    """Assess explicit final-stage USER only. Never resolve a base image or a build argument.

    Lines, comments, the escape directive and continuations are read as BuildKit reads them. USER_INHERITED when
    the final stage has no USER instruction. USER_UNKNOWN when CRAB cannot tell: no FROM, a final USER or FROM it
    cannot read, a keyword split across lines that may be FROM or USER and that no later FROM or USER settles, or
    any heredoc."""
    user = None  # None: the final stage has no USER; False: its user cannot be read.
    escape = "\\"
    directives = True
    continued = False
    stage = False
    for line, raw in enumerate(source.split("\n"), 1):
        raw = raw.rstrip("\r")
        instruction = raw.strip()
        if directives:
            text = raw.lstrip(GO_SPACE)
            if text.startswith("#"):
                body = text[1:].strip(GO_SPACE)
                directive = DIRECTIVE.match(body)
                if directive and directive.end() < len(body):
                    if directive[1].lower() == "escape" and directive.end() == len(body) - 1 and body[-1] == "`":
                        escape = "`"
                    continue
            directives = False
        if not instruction or instruction.startswith("#"):
            continue
        tail = raw.rstrip(" \t")
        # The escape character at the end continues the line unless another escape character escapes it.
        was_continued, continued = continued, tail.endswith(escape) and tail[-2:-1] != escape
        if "<<" in instruction:
            # A heredoc body can contain text that looks like top-level FROM/USER.
            return [], [USER_UNKNOWN]
        if was_continued:
            continue
        parts = instruction.split(None, 1)
        keyword = parts[0].upper()
        if continued and len(parts) == 1 and ("FROM".startswith(keyword[:-1]) or "USER".startswith(keyword[:-1])):
            # BuildKit joins the lines before it reads the keyword, so this may be FROM or USER.
            user = False
        elif keyword == "FROM":
            stage = True
            # Without an image on this line, CRAB cannot tell that the stage inherits a base image's user.
            user = None if len(parts) == 2 and parts[1] != escape else False
        elif keyword == "USER" and stage:
            user = False
            if not continued and len(parts) == 2:
                identity = parts[1].partition(":")[0]
                if re.fullmatch(r"[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?", parts[1]):
                    user = line, identity
    if not stage or user is False:
        return [], [USER_UNKNOWN]
    if user is None:
        return [], [USER_INHERITED]
    if user[1] == "root" or re.fullmatch("0+", user[1]):
        return [Hit("CRAB-CTR-001", user[0], "medium",
                    "Final stage explicitly selects root. Review whether a non-root USER is sufficient.")], []
    return [], []
