"""Revision identity of a checkout, read from `.git` as bounded untrusted files. Git is never run.

HEAD is a claim made by the checkout. It is not verified against the work tree, so uncommitted
changes are not detected here; subject.source_check rechecks each flagged span instead. The branch
HEAD attaches to is read the same way.
"""
import os
import re
import stat

HEAD_LIMIT = 4096
PACKED_REFS_LIMIT = 4 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
HEX = re.compile(r"[0-9a-f]+")
REF = re.compile(r"refs/[A-Za-z0-9._/-]+")
MATCHED = ("checkout_match", "asserted_match")
_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


class RevisionConflict(ValueError):
    """The checkout's HEAD and the operator's --revision name different revisions."""


def _read(base, parts, limit):
    """Bytes of base/parts, or None unless each step is a real directory and the last a small regular file."""
    path = base
    for part in parts[:-1]:
        path = os.path.join(path, part)
        try:
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                return None
        except OSError:
            return None
    path = os.path.join(path, parts[-1])
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        fd = os.open(path, _FLAGS)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        chunks, size = [], 0
        while size <= limit:
            chunk = os.read(fd, limit + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    return data if len(data) <= limit else None


def _line(data):
    """The single ASCII line of a HEAD or loose ref file."""
    try:
        text = data.decode("ascii")
    except (AttributeError, UnicodeDecodeError):
        return None
    # Git trims trailing whitespace from ref files, so a CRLF ending (Windows editors) is accepted too.
    text = text.removesuffix("\n").removesuffix("\r")
    return text if text and not any(ord(c) < 32 or ord(c) == 127 for c in text) else None


def _valid_ref(name):
    parts = name.split("/")
    return bool(REF.fullmatch(name)) and all(part and part not in (".", "..") for part in parts)


def _packed(git, name):
    data = _read(git, ["packed-refs"], PACKED_REFS_LIMIT)
    try:
        text = data.decode("ascii")
    except (AttributeError, UnicodeDecodeError):
        return None
    for row in text.splitlines():
        if row.startswith(("#", "^")):
            continue
        value, _, ref = row.partition(" ")
        if ref == name:
            return value if SHA.fullmatch(value) else None
    return None


def _head(root):
    """(root/.git, the line of its HEAD), with None for the line unless .git is a real directory."""
    git = os.path.join(os.fspath(root), ".git")
    try:
        if not stat.S_ISDIR(os.lstat(git).st_mode):
            return git, None
    except OSError:
        return git, None
    return git, _line(_read(git, ["HEAD"], HEAD_LIMIT))


def _resolve(git, value):
    """The commit ID a HEAD line names, following symbolic refs at most four levels deep, or None."""
    for _ in range(5):
        if value is None:
            return None
        if SHA.fullmatch(value):
            return value
        if not value.startswith("ref:"):
            return None
        name = value[4:].strip(" ")
        if not _valid_ref(name):
            return None
        loose = _read(git, name.split("/"), HEAD_LIMIT)
        value = _line(loose) if loose is not None else _packed(git, name)
    return None


def _branch(value):
    """The branch a HEAD line attaches to directly, or None."""
    if value is None or not value.startswith("ref:"):
        return None
    name = value[4:].strip(" ")
    if not name.startswith("refs/heads/") or not _valid_ref(name):
        return None
    return name[len("refs/heads/"):]


def read_head(root):
    """The 40- or 64-hex commit ID HEAD names in root/.git, or None.

    A `.git` file (gitdir pointer) or symlink is not followed. Symbolic refs resolve through a loose
    ref or packed-refs, at most four levels deep.
    """
    return _resolve(*_head(root))


def read_branch(root):
    """The branch name HEAD attaches to in root/.git, such as `main` or `feature/x`, or None.

    Only a direct `ref: refs/heads/<name>` counts; a detached HEAD, another ref namespace, a `.git`
    file or symlink and an invalid or oversized HEAD give None. The name is checked as a ref, not as
    a command-line argument: a caller that passes it on filters it further. The branch need not have
    a commit yet; use read_head_and_branch when a revision must come from the same HEAD.
    """
    return _branch(_head(root)[1])


def read_head_and_branch(root):
    """(read_head, read_branch) of root, both taken from a single read of HEAD.

    Reading HEAD once means a checkout that switches branch meanwhile cannot pair the commit of one
    branch with the name of another. The ref HEAD names is read afterwards, so the commit is the one
    that same branch holds by then.
    """
    git, value = _head(root)
    return _resolve(git, value), _branch(value)


def same_revision(left, right):
    """Equal identifiers, or hex commit IDs where the shorter (at least 7 digits) prefixes the other."""
    if left == right:
        return True
    left, right = left.lower(), right.lower()
    if not (HEX.fullmatch(left) and HEX.fullmatch(right)):
        return False
    short, full = sorted((left, right), key=len)
    return len(short) >= 7 and full.startswith(short)


def revision_check(report_revision, checkout_revision, asserted_revision):
    """checkout_match, asserted_match, mismatch or unknown; RevisionConflict when HEAD and --revision differ.

    The checkout's HEAD outranks the operator's assertion, which is recorded as the weaker asserted_match.
    A report revision that is not a hex commit ID (`scan --revision` accepts any label) cannot be compared
    with HEAD, so it is unknown rather than a mismatch; two operator labels are compared as given.
    """
    if checkout_revision and asserted_revision and not same_revision(checkout_revision, asserted_revision):
        raise RevisionConflict("conflicting revisions")
    if checkout_revision:
        observed, state = checkout_revision, "checkout_match"
    elif asserted_revision:
        observed, state = asserted_revision, "asserted_match"
    else:
        return "unknown"
    if not report_revision:
        return "unknown"
    if same_revision(report_revision, observed):
        return state
    if state == "checkout_match" and not HEX.fullmatch(report_revision.lower()):
        return "unknown"  # a label such as a tag cannot be compared with HEAD's commit ID
    return "mismatch"


def context_integrity(state):
    """Integrity of excerpt lines outside the fingerprint-checked span."""
    return "revision" if state in MATCHED else "none"
