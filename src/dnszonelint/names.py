"""Domain name helpers for presentation-format names (RFC 1035 5.1).

Names are kept in presentation form with their escapes intact. Comparison
uses the lowercased form; label splitting honours backslash escapes.
"""

from __future__ import annotations

ROOT = "."


def is_absolute(name: str) -> bool:
    """True when the name ends with an unescaped dot."""
    if not name.endswith("."):
        return False
    backslashes = 0
    i = len(name) - 2
    while i >= 0 and name[i] == "\\":
        backslashes += 1
        i -= 1
    return backslashes % 2 == 0


def split_labels(name: str) -> list[str]:
    """Split a presentation name into labels, keeping escapes. Root gives []."""
    if name in ("", ROOT):
        return []
    labels: list[str] = []
    buf: list[str] = []
    i = 0
    while i < len(name):
        ch = name[i]
        if ch == "\\" and i + 1 < len(name):
            if len(name[i + 1 : i + 4]) == 3 and name[i + 1 : i + 4].isdigit():
                buf.append(name[i : i + 4])
                i += 4
            else:
                buf.append(name[i : i + 2])
                i += 2
            continue
        if ch == ".":
            labels.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf or not is_absolute(name):
        labels.append("".join(buf))
    return labels


def label_wire_length(label: str) -> int:
    """Length of a label on the wire, counting each escape as one octet."""
    n = 0
    i = 0
    while i < len(label):
        if label[i] == "\\" and i + 1 < len(label):
            i += 4 if label[i + 1 : i + 4].isdigit() and len(label[i + 1 : i + 4]) == 3 else 2
        else:
            i += 1
        n += 1
    return n


def make_absolute(name: str, origin: str) -> str:
    if name == "@":
        return origin
    if is_absolute(name):
        return name
    if origin == ROOT:
        return name + "."
    return f"{name}.{origin}"


def canon(name: str) -> str:
    """Canonical comparison form: ASCII lowercase."""
    return name.lower()


def validate(name: str) -> str | None:
    """Return an error message for an invalid absolute name, else None."""
    if name == ROOT:
        return None
    if ".." in name.replace("\\.", ""):
        return f"empty label in name {name!r}"
    labels = split_labels(name)
    total = 1
    for label in labels:
        length = label_wire_length(label)
        if length == 0:
            return f"empty label in name {name!r}"
        if length > 63:
            return f"label longer than 63 octets in {name!r}"
        total += length + 1
    if total > 255:
        return f"name longer than 255 octets: {name[:40]}..."
    return None


def is_subdomain(name: str, parent: str) -> bool:
    """True when name equals parent or sits below it (label-wise)."""
    p = split_labels(canon(parent))
    if not p:
        return True
    n = split_labels(canon(name))
    return len(n) >= len(p) and n[len(n) - len(p) :] == p


def is_strict_subdomain(name: str, parent: str) -> bool:
    return is_subdomain(name, parent) and canon(name) != canon(parent)


def parent_of(name: str) -> str:
    labels = split_labels(name)
    if len(labels) <= 1:
        return ROOT
    return ".".join(labels[1:]) + "."


def relativize(name: str, origin: str) -> str:
    """Shorten an absolute name for display relative to origin."""
    if canon(name) == canon(origin):
        return "@"
    if is_strict_subdomain(name, origin):
        n = split_labels(name)
        o = split_labels(origin)
        return ".".join(n[: len(n) - len(o)])
    return name
