"""CRAB-PS-001: PowerShell download-and-execute review (a fetched script run without verification).

Scripts are untrusted text. A single linear lexer reads code, comments and strings without executing
anything; nesting is tracked with an explicit stack and capped. Hits keep the rule and line only: no
matched text, URL or command is retained.
"""
import re

from .rules import Hit

RULE = "CRAB-PS-001"
SEVERITY = "medium"
MESSAGE = "Download the script to a file, verify its signature or checksum, then run it."
CWE = {RULE: ["CWE-494"]}
SUFFIXES = (".ps1", ".psm1")
MAX_NESTING = 256
# Command strings re-read as code: pwsh -Command "..." (1) and a -Command string inside that (2).
MAX_EMBEDDING = 2

# PowerShell accepts typographic quotes and dashes as their ASCII forms.
SQ = "'\u2018\u2019\u201a\u201b"
DQ = '"\u201c\u201d\u201e'
DASHES = str.maketrans("\u2013\u2014\u2015", "---")
WORD_CHUNK = re.compile("[^\\s|;&(){},=`\\[\"'\u2018-\u201e]+")
SPACE_RUN = re.compile(r"[^\S\n]+")
SQ_QUOTE = re.compile(f"[{SQ}]")
DQ_QUOTE = re.compile(f"[{DQ}]")
SQ_HERE_END = re.compile(f"\n[{SQ}]@")
DQ_SPECIAL = re.compile(f"[`${DQ}]")
HERE_SPECIAL = re.compile("[`$\n]")
BRACKET_SPECIAL = re.compile(f"[\\[\\]{SQ}{DQ}]")
HERE_HEADER = re.compile(r"[^\S\n]*\n")
# A backtick-escaped quote or a doubled quote inside "..." is one literal quote character.
DQ_ESCAPE = re.compile(f"`(.)|([{DQ}])[{DQ}]", re.DOTALL)
# pwsh's -Command parameter (any unambiguous prefix, optionally with a colon) inside an argument string.
COMMAND_ARG = re.compile(r"(?<!\S)[-\u2013-\u2015]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?::|(?=\s)|\Z)",
                         re.IGNORECASE)

FETCH = frozenset({"irm", "iwr", "curl", "wget", "invoke-restmethod", "invoke-webrequest", "curl.exe", "wget.exe"})
DOWNLOAD_MEMBERS = frozenset({"downloadstring", "downloaddata", "downloadstringtaskasync", "downloaddatataskasync"})
IEX = frozenset({"iex", "invoke-expression"})
# Invoke-Expression by name: bare or module-qualified. A path such as `C:\a\iex` runs a script file.
IEX_NAMES = IEX | {"microsoft.powershell.utility\\" + name for name in IEX}
METHOD_EXECUTORS = frozenset({"[scriptblock]::create", "[system.management.automation.scriptblock]::create",
                              "[management.automation.scriptblock]::create",
                              "$executioncontext.invokecommand.invokescript",
                              "$executioncontext.invokecommand.newscriptblock"})
POWERSHELL = frozenset({"pwsh", "pwsh.exe", "powershell", "powershell.exe"})
START_PROCESS = frozenset({"start-process", "saps", "start"})
START_SWITCHES = ("-wait", "-nonewwindow", "-passthru", "-usenewenvironment", "-loaduserprofile")
ARGUMENT_GROUPS = ("(", "$(", "@(")
# Operators after which a command name starts. `&` is the call operator in command position and the
# background operator, which ends the statement, elsewhere; `=` is an assignment.
COMMAND_FOLLOWS = frozenset({"|", ";", "&&", "||", "&", "="})
# Statement keywords whose operand is a pipeline: `return irm $u | iex` runs irm.
PIPELINE_KEYWORDS = frozenset({"return", "throw", "exit"})


class Tok:
    __slots__ = ("kind", "text", "line", "start", "end", "content", "content_line", "subs", "fetch")

    def __init__(self, kind, text, line, start, end):
        self.kind, self.text, self.line, self.start, self.end = kind, text, line, start, end
        self.content, self.content_line, self.subs, self.fetch = "", line, [], False


class Group:
    __slots__ = ("kind", "items", "line", "start", "closer", "fetch")

    def __init__(self, kind, line, start, closer):
        self.kind, self.items, self.line, self.start, self.closer, self.fetch = kind, [], line, start, closer, False


def decode(raw):
    """UTF-16 with a BOM, else UTF-8 (optional BOM), else cp1252 (one character per byte)."""
    try:
        if raw[:4] == b"\xff\xfe\x00\x00":
            raise ValueError  # UTF-32
        if raw[:2] == b"\xff\xfe":
            return raw[2:].decode("utf-16-le")
        if raw[:2] == b"\xfe\xff":
            return raw[2:].decode("utf-16-be")
        # BOM-less UTF-16 of ASCII text is valid UTF-8 with interleaved NULs; reject it rather than scan it.
        if b"\x00" in raw:
            raise ValueError
    except ValueError:
        raise ValueError("PowerShell encoding unsupported") from None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _norm(text):
    return text.lower().translate(DASHES).replace("`", "")


def _unescape_dq(raw):
    return DQ_ESCAPE.sub(lambda m: m.group(2) or (m.group(1) if m.group(1) in DQ else m.group(0)), raw)


def lex(text, base_line):
    """Tokens of `text` as a tree of groups; returns every group, each created after its parent."""
    n = len(text)
    top = Group("", base_line, 0, None)
    groups, stack = [top], [top]
    cursor = [0, base_line]

    def line_at(position):  # positions are requested in increasing order, so counting stays linear
        cursor[1] += text.count("\n", cursor[0], position)
        cursor[0] = position
        return cursor[1]

    def push(frame):
        if len(stack) > MAX_NESTING:
            raise ValueError("PowerShell nesting limit")
        parent = stack[-1]
        (parent.subs if type(parent) is Tok else parent.items).append(frame)
        stack.append(frame)

    def open_group(kind, start, closer):
        group = Group(kind, line_at(start), start, closer)
        push(group)
        groups.append(group)

    def emit(kind, value, start, end):
        stack[-1].items.append(Tok(kind, value, line_at(start), start, end))

    def finish(token, end):
        raw = text[token.end:end] if end > token.end else ""
        token.content = raw if token.kind == "here" else _unescape_dq(raw)
        token.kind = "str"

    def brackets(j):
        depth = 0
        while True:
            m = BRACKET_SPECIAL.search(text, j)
            if m is None:
                return n
            j = m.start()
            c = text[j]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth <= 0:
                    return j + 1
            else:
                close = (SQ_QUOTE if c in SQ else DQ_QUOTE).search(text, j + 1)
                if close is None:
                    return n
                j = close.start()
            j += 1

    def word_end(i):
        j = i
        while j < n:
            m = WORD_CHUNK.match(text, j)
            if m:
                j = m.end()
            if j >= n:
                break
            c = text[j]
            if c == "[":
                j = brackets(j)
            elif c == "`" and not text.startswith(("`\n", "`\r\n"), j):
                j += 2
            else:
                break
        return max(j, i + 1)

    def single_quoted(i):
        parts = []
        j = i + 1
        while True:
            m = SQ_QUOTE.search(text, j)
            if m is None:
                parts.append(text[j:])
                return "".join(parts), n
            k = m.start()
            parts.append(text[j:k])
            if k + 1 < n and text[k + 1] in SQ:
                parts.append("'")
                j = k + 2
            else:
                return "".join(parts), k + 1

    i = 0
    while i < n:
        frame = stack[-1]
        if type(frame) is Tok:  # inside an expandable string; only $( ... ) is code
            here = frame.kind == "here"
            m = (HERE_SPECIAL if here else DQ_SPECIAL).search(text, i)
            if m is None:
                finish(frame, n)
                stack.pop()
                i = n
                continue
            j = m.start()
            c = text[j]
            if c == "`":
                i = j + 2
            elif c == "$":
                if text.startswith("$(", j):
                    open_group("$(", j, ")")
                    i = j + 2
                else:
                    i = j + 1
            elif here:  # newline: a closing "@ must start a line
                if j + 2 < n and text[j + 1] in DQ and text[j + 2] == "@":
                    finish(frame, j - 1 if j > frame.end and text[j - 1] == "\r" else j)
                    stack.pop()
                    i = j + 3
                else:
                    i = j + 1
            elif j + 1 < n and text[j + 1] in DQ:
                i = j + 2
            else:
                finish(frame, j)
                stack.pop()
                i = j + 1
            continue
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "\n":
            emit("nl", "\n", i, i + 1)
            i += 1
        elif c.isspace():
            i = SPACE_RUN.match(text, i).end()
        elif c == "`" and (nxt == "\n" or text.startswith("`\r\n", i)):
            i += 2 if nxt == "\n" else 3  # line continuation
        elif c == "#":
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif c == "<" and nxt == "#":
            end = text.find("#>", i + 2)
            i = n if end < 0 else end + 2
        elif c in SQ:
            content, end = single_quoted(i)
            token = Tok("str", c, line_at(i), i, end)
            token.content, token.content_line = content, token.line
            stack[-1].items.append(token)
            i = end
        elif c in DQ:
            token = Tok("dq", c, line_at(i), i, i + 1)
            push(token)
            i += 1
        elif c == "@" and nxt and nxt in SQ + DQ and HERE_HEADER.match(text, i + 2):
            header = HERE_HEADER.match(text, i + 2).end()
            if nxt in SQ:
                m = SQ_HERE_END.search(text, header - 1)
                end = n if m is None else m.start()
                token = Tok("str", nxt, line_at(i), i, n if m is None else m.end())
                token.content = text[header:end].removesuffix("\r") if end > header else ""
                token.content_line = line_at(header)
                stack[-1].items.append(token)
                i = token.end
            else:
                token = Tok("here", nxt, line_at(i), i, header)
                push(token)
                token.content_line = line_at(header)
                i = header - 1  # the header newline lets an immediate "@ close the string
        elif c in "@$" and nxt == "(":
            open_group(c + "(", i, ")")
            i += 2
        elif c == "@" and nxt == "{":
            open_group("@{", i, "}")
            i += 2
        elif c in "({":
            open_group(c, i, ")" if c == "(" else "}")
            i += 1
        elif c in ")}":
            # A closer that does not match the innermost group is ignored (constant time, no backtracking).
            if type(frame) is Group and frame.closer == c:
                stack.pop()
            i += 1
        elif c in "|&" and nxt == c:
            emit("op", c + c, i, i + 2)
            i += 2
        elif c in "|&;,=":
            emit("op", c, i, i + 1)
            i += 1
        elif c == "." and (not nxt or nxt.isspace()):
            emit("op", ".", i, i + 1)  # dot-source
            i += 1
        elif c == "$" and nxt == "{":
            end = text.find("}", i)
            end = n if end < 0 else end + 1
            emit("word", _norm(text[i:end]), i, end)
            i = end
        else:
            end = word_end(i)
            emit("word", _norm(text[i:end]), i, end)
            i = end
    for frame in stack[1:]:
        if type(frame) is Tok:
            finish(frame, n)
    return groups


def _basename(name):
    return re.split(r"[\\/]", name)[-1]


def _plain(token):
    """A bare command or argument word: not a $variable, -parameter or .member form."""
    return type(token) is Tok and token.kind == "word" and token.text[:1] not in ("$", "-", ".")


def _call(token, items, k):
    """True when items[k + 1] is the argument list of a method call spelled by token."""
    return k + 1 < len(items) and type(items[k + 1]) is Group and items[k + 1].kind == "(" and \
        items[k + 1].start == token.end


def _is_fetch(token, items, k, command):
    """A fetch command name (only in command position: an argument `irm` is a literal string) or a download
    member call (any expression position)."""
    if command and _plain(token) and _basename(token.text) in FETCH:
        return True
    head, dot, member = token.text.rpartition(".")
    return bool(dot) and member in DOWNLOAD_MEMBERS and not head.startswith("-") and _call(token, items, k)


def _member_fetch(token):
    """A fetch spelled as a download member call, `(...).DownloadString(...)` or `$w.DownloadString(...)`:
    an expression argument, unlike a bare `irm` word, which an argument position reads as a literal."""
    return type(token) is Tok and token.kind == "word" and token.fetch and \
        token.text.rpartition(".")[2] in DOWNLOAD_MEMBERS


def _quoted_fetch(token):
    """The literal string a call operator invokes names a fetch command (`& 'irm' $u`)."""
    return type(token) is Tok and token.kind == "str" and not token.subs and \
        _basename(token.content.lower()) in FETCH


def _mark(groups):
    """Bottom-up: a group contains a fetch if any token, nested group or string subexpression does.
    Command position: a group's first item, or an item after a newline, a COMMAND_FOLLOWS operator, a
    dot-source `.` that is itself in command position, a PIPELINE_KEYWORDS word or attribute (`[...]`) in
    command position, or a `param(...)` block."""
    for group in reversed(groups):
        items = group.items
        command, call, param, comma = True, False, False, False
        for k, item in enumerate(items):
            if type(item) is Tok and item.kind == "nl":
                command = command or not comma  # a newline after a trailing `,` continues the arguments
                call = param = False
                continue
            after_call, after_param = call, param
            call = param = False
            comma = type(item) is Tok and item.kind == "op" and item.text == ","
            if type(item) is Group:
                group.fetch = group.fetch or item.fetch
                command = after_param and item.kind == "("  # statements follow a param block
            elif item.kind == "op" and item.text in COMMAND_FOLLOWS:
                call = item.text == "&" and command  # elsewhere `&` is the background operator
                command = True
            elif item.kind == "op" and item.text == ".":
                call = command  # dot-source keeps command position; an argument `.` does not start one
            else:
                keep = False
                if item.kind == "word" and _is_fetch(item, items, k, command):
                    item.fetch = group.fetch = True
                elif item.kind == "word" and command:
                    param = item.text == "param"
                    keep = item.text in PIPELINE_KEYWORDS or item.text[:1] == "[" and item.text[-1:] == "]"
                elif item.kind == "str" and (any(sub.fetch for sub in item.subs)
                                             or command and after_call and _quoted_fetch(item)):
                    item.fetch = group.fetch = True
                command = keep


def _pipelines(items):
    """Split a statement list into pipelines of elements. `;`, `&&`, `||` and newlines end a pipeline,
    except a newline after a trailing `|` or `,`, or before a leading `|`."""
    pipeline, element, pending = [], [], False
    for item in items:
        if type(item) is Tok and item.kind == "nl":
            if not pending and element and type(element[-1]) is Tok and element[-1].kind == "op" and \
                    element[-1].text == ",":
                continue
            pending = pending or bool(element) or not pipeline
            continue
        if type(item) is Tok and item.kind == "op" and item.text == "|":
            pending = False
            pipeline.append(element)
            element = []
            continue
        if pending:
            pending = False
            pipeline.append(element)
            yield pipeline
            pipeline, element = [], []
        if type(item) is Tok and item.kind == "op" and item.text in (";", "&&", "||"):
            pipeline.append(element)
            yield pipeline
            pipeline, element = [], []
            continue
        element.append(item)
    pipeline.append(element)
    yield pipeline


def _is_iex(token, call):
    """`iex` as a bare command word, or as the literal string a call operator invokes (`& 'iex'`)."""
    if call and type(token) is Tok and token.kind == "str" and not token.subs:
        return token.content.lower() in IEX_NAMES
    return token is not None and _plain(token) and token.text in IEX_NAMES


def _command_param(token):
    if type(token) is not Tok or token.kind != "word":
        return False
    name = token.text.rstrip(":")
    return len(name) >= 2 and "-command".startswith(name)


def _take(items, k):
    """One argument value, including a comma-separated list, starting at items[k]."""
    values = items[k:k + 1]
    while k + 2 < len(items) and type(items[k + 1]) is Tok and items[k + 1].text == ",":
        values.append(items[k + 2])
        k += 2
    return values, k + 1


def _program(token):
    """Lowercased basename of a literal program, or None for a variable or an expression."""
    if type(token) is Tok and token.kind == "str" and not token.subs:
        return _basename(token.content.strip().lower())
    if type(token) is Tok and token.kind == "word" and not token.text.startswith("$"):
        return _basename(token.text)
    return None


def _unquote_command_line(text):
    """Remove one layer of Windows command-line quoting (`"` groups, `\\"` is a literal quote, backslashes
    before a quote are halved), as the child process does when it splits its arguments. Only quote and
    backslash characters are removed, so line numbers in the result are unchanged."""
    out, pos = [], 0
    while True:
        quote = text.find('"', pos)
        if quote < 0:
            out.append(text[pos:])
            return "".join(out)
        slash = quote
        while slash > pos and text[slash - 1] == "\\":
            slash -= 1
        out.append(text[pos:slash])
        out.append("\\" * ((quote - slash) // 2))
        if (quote - slash) % 2:
            out.append('"')
        pos = quote + 1


def _start_process(args, depth, jobs):
    """Start-Process [-FilePath] pwsh [-ArgumentList] "... -Command <code>": queue <code>."""
    file_path = argument_list = None
    positional = []
    k = 0
    while k < len(args):
        item = args[k]
        name = item.text.rstrip(":") if type(item) is Tok and item.kind == "word" else ""
        if len(name) >= 2 and name.startswith("-"):
            if "-argumentlist".startswith(name) or name == "-args":
                argument_list, k = _take(args, k + 1)
            elif "-filepath".startswith(name) or name in ("-path", "-pspath"):
                file_path, k = _take(args, k + 1)
            elif any(switch.startswith(name) for switch in START_SWITCHES):
                k += 1
            else:
                _, k = _take(args, k + 1)
            continue
        value, k = _take(args, k)
        positional.append(value)
    if file_path is None and positional:
        file_path = positional.pop(0)
    if argument_list is None and positional:
        argument_list = positional[0]
    if file_path and len(file_path) == 1 and _program(file_path[0]) not in (None, *POWERSHELL):
        return  # a literal non-PowerShell program
    # Start-Process joins the elements with spaces into the child's raw command line, whose double quotes
    # group the child's arguments; -Command joins those into the code to run. Literal elements after
    # -Command are joined the same way; a line continuation stands in for a space where the next element
    # starts on a later line, so lines are kept. A variable or expression element ends the joined text.
    found = False
    parts, start, end = None, 0, 0
    for value in argument_list or ():
        literal = type(value) is Tok and value.kind == "str"
        if not found:
            m = COMMAND_ARG.search(value.content) if literal else None
            if m:
                found = True
                start = value.content_line + value.content.count("\n", 0, m.end())
                parts = [value.content[m.end():]]
                end = start + parts[0].count("\n")
            continue
        if not literal:
            if parts is not None:
                jobs.append((_unquote_command_line("".join(parts)), start, depth + 1))
            parts = None
            continue
        if parts is None:
            parts, start = [value.content], value.content_line
        else:
            parts.append(" `\n" * max(value.content_line - end, 0) or " ")
            parts.append(value.content)
        end = value.content_line + value.content.count("\n")
    if parts is not None:
        jobs.append((_unquote_command_line("".join(parts)), start, depth + 1))


def _embedded(element, call, depth, jobs):
    """Form C: command strings handed to a PowerShell process, gated on the command word."""
    if call:  # & $pwsh ... or & "...\pwsh.exe" ...: a variable or expression may name PowerShell
        if len(element) < 2:
            return
        program = _program(element[1])
        args = element[2:]
        if program is not None and program not in POWERSHELL:
            return
    else:
        program = _program(element[0])
        args = element[1:]
        if program in START_PROCESS:
            _start_process(args, depth, jobs)
            return
        if program not in POWERSHELL:
            return
    command = False
    for item in args:
        if _command_param(item):
            command = True
        elif command and type(item) is Tok and item.kind == "str":
            jobs.append((item.content, item.content_line, depth + 1))


def _analyse(pipeline, lines, jobs, depth):
    fetched = False
    for element in pipeline:
        start = 0
        while start + 1 < len(element) and type(element[start]) is Tok and element[start].kind == "word" and \
                type(element[start + 1]) is Tok and element[start + 1].text == "=":
            start += 2  # assignment: the command follows `=`
        element = element[start:] if start else element
        if not element:
            continue
        first = element[0]
        call = type(first) is Tok and first.kind == "op" and first.text in ("&", ".")
        command = (element[1] if len(element) > 1 else None) if call else first
        offset = 2 if call else 1
        if _is_iex(command, call):
            # (A) a fetch earlier in the pipeline; (B) a fetch in an argument group, a string subexpression
            # or a download member call.
            if fetched or any(item.fetch and (type(item) is Tok and item.kind == "str"
                                              or type(item) is Group and item.kind in ARGUMENT_GROUPS)
                              or _member_fetch(item) for item in element[offset:]):
                lines.add(command.line)
        for k, item in enumerate(element):
            # (B) [scriptblock]::Create(<fetch>) and $ExecutionContext.InvokeCommand script methods.
            if type(item) is Tok and item.kind == "word" and item.text.replace(" ", "") in METHOD_EXECUTORS \
                    and _call(item, element, k) and element[k + 1].fetch:
                lines.add(item.line)
        if depth < MAX_EMBEDDING and (call or type(first) is Tok):
            _embedded(element, call, depth, jobs)
        fetched = fetched or any(item.fetch for item in element)


def inspect(source):
    """Yield one CRAB-PS-001 hit per line where fetched content reaches an evaluator."""
    lines = set()
    jobs = [(source, 1, 0)]
    while jobs:
        text, base_line, depth = jobs.pop()
        groups = lex(text, base_line)
        _mark(groups)
        for group in groups:
            for pipeline in _pipelines(group.items):
                _analyse(pipeline, lines, jobs, depth)
    for line in sorted(lines):
        yield Hit(RULE, line, SEVERITY, MESSAGE)
