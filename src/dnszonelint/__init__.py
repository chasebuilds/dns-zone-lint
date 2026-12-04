"""dns-zone-lint: offline DNS zone file and email-auth record linter."""

__version__ = "0.1.0"

from .lint import LintResult, lint_paths, lint_text, lint_zones  # noqa: E402
from .parser import parse_file, parse_text, serialize  # noqa: E402

__all__ = ["LintResult", "__version__", "lint_paths", "lint_text", "lint_zones", "parse_file", "parse_text", "serialize"]
