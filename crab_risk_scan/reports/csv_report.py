"""CSV export: one row per finding (observation).

The trailing ``group`` column holds the finding's correlation group ID, empty when no group lists it, and
``group_primary`` is ``true`` for the one row that represents its group in counts and prioritised tables.

Text cells that a spreadsheet would evaluate as a formula (leading ``=``, ``+``,
``-``, ``@``, tab or carriage return) are prefixed with an apostrophe.
"""
import csv
import io

from . import summary

COLUMNS = ("severity", "category", "kind", "producer", "rule", "title", "path", "line", "end_line",
           "package", "version", "fixed_version", "cwe", "cvss", "epss", "kev", "status",
           "exception_status", "new", "fingerprint", "group", "group_primary")

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def guard(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def row(finding):
    package = finding.get("package") or {}
    return {
        "severity": finding["severity"],
        "category": finding["category"],
        "kind": finding["kind"],
        "producer": finding["producer"],
        "rule": finding["rule"],
        "title": summary.title(finding),
        "path": finding.get("path"),
        "line": finding.get("line"),
        "end_line": finding.get("end_line"),
        "package": package.get("name"),
        "version": package.get("version"),
        "fixed_version": finding.get("fixed_version"),
        "cwe": ";".join(finding.get("cwe") or ()),
        "cvss": (finding.get("cvss") or {}).get("score"),
        "epss": (finding.get("epss") or {}).get("score"),
        "kev": finding.get("kev") is True,
        "status": "suppressed" if finding.get("suppressed") else "open",
        "exception_status": (finding.get("exception") or {}).get("status"),
        "new": finding.get("new") if "new" in finding else None,
        "fingerprint": finding["fingerprint"],
    }


def render(report):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\r\n")
    writer.writeheader()
    placement = {}
    for group, members in summary.units(report):
        first = summary.lead(members)
        for finding in members:
            placement[id(finding)] = ((group or {}).get("id"), finding is first)
    for finding in report["findings"]:
        group, primary = placement[id(finding)]
        values = {**row(finding), "group": group, "group_primary": primary}
        writer.writerow({key: guard(value) for key, value in values.items()})
    return buffer.getvalue()
