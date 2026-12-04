"""Data model shared by the parser, the rules and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ParseError:
    line: int
    message: str
    file: str = ""

    def __str__(self) -> str:
        where = f"{self.file}:" if self.file else ""
        return f"{where}{self.line}: {self.message}"


@dataclass
class Record:
    owner: str  # absolute, lowercased
    ttl: int
    rclass: str
    rtype: str
    rdata: tuple[str, ...]  # canonical presentation fields
    line: int
    file: str = ""
    data: dict = field(default_factory=dict, compare=False, repr=False)
    raw_names: dict = field(default_factory=dict, compare=False, repr=False)
    owner_raw: str = field(default="", compare=False, repr=False)
    ttl_explicit: bool = field(default=False, compare=False, repr=False)
    disabled: frozenset = field(default=frozenset(), compare=False, repr=False)

    def key(self) -> tuple:
        return (self.owner, self.ttl, self.rclass, self.rtype, self.rdata)

    def rrset_key(self) -> tuple:
        return (self.owner, self.rclass, self.rtype)

    def to_text(self) -> str:
        return f"{self.owner} {self.ttl} {self.rclass} {self.rtype} {' '.join(self.rdata)}".rstrip()

    @property
    def target(self) -> str | None:
        return self.data.get("target")

    @property
    def text(self) -> str:
        """Joined TXT/SPF character-strings, decoded as UTF-8."""
        return self.data.get("text", "")


@dataclass
class Zone:
    origin: str  # apex, absolute lowercased
    file: str = ""
    records: list[Record] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)
    file_disabled: dict = field(default_factory=dict)  # file -> set of codes
    authoritative: bool = True  # False for a single record checked on its own


SEVERITIES = ("error", "warning", "info")
SEVERITY_RANK = {"error": 3, "warning": 2, "info": 1}


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    file: str = ""
    line: int = 0
    name: str = ""
    zone: str = ""

    def sort_key(self) -> tuple:
        return (self.file, self.line, -SEVERITY_RANK[self.severity], self.code, self.message)

    def to_dict(self) -> dict:
        from .rules import RULES

        rule = RULES.get(self.code)
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "name": self.name,
            "zone": self.zone,
            "title": rule.title if rule else "",
            "citation": rule.citation if rule else "",
            "hint": rule.hint if rule else "",
        }
