"""Write a scan as a readable Markdown or HTML report."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import version

from jinja2 import Environment, PackageLoader, StrictUndefined

from ssc.models import Result, ScanResult, Severity
from ssc.reporters.text import markdown, printable


@dataclass(frozen=True)
class Problem:
    """One failed check, with every Result that has the same severity."""

    results: tuple[Result, ...]

    @property
    def info(self) -> Result:
        """Any of the results: they share the title, severity and advice."""
        return self.results[0]


def _problems(findings: Iterable[Result]) -> list[Problem]:
    groups: dict[tuple[int, str], list[Result]] = {}
    for result in findings:
        groups.setdefault((-result.severity.rank, result.id), []).append(result)
    return [Problem(tuple(groups[key])) for key in sorted(groups)]


def _headline(scan: ScanResult) -> str:
    if scan.findings:
        worst = max((r.severity for r in scan.findings), key=lambda severity: severity.rank)
        count = sum(r.severity is worst for r in scan.findings)
        if count == 1:
            return f"Start with the {worst.lower()} finding"
        return f"Start with the {count} {worst.lower()} findings"
    if not scan.passed:
        return "Nothing could be checked"
    if scan.skipped or scan.errors:
        return "No problems were found, but some things could not be checked"
    return "No problems were found"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _render(template: str, scan: ScanResult, now: datetime, html: bool) -> str:
    environment = Environment(  # nosec B701 - on for HTML; Markdown has its own filter
        loader=PackageLoader("ssc.reporters"),
        autoescape=html,  # noqa: S701 - see above
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
    )
    environment.filters["safe_text"] = printable if html else markdown
    severities = sorted(Severity, key=lambda severity: -severity.rank)
    return environment.get_template(template).render(
        headline=_headline(scan),
        problems=_problems(scan.findings),
        counts=[(s, sum(r.severity is s for r in scan.findings)) for s in severities],
        totals=f"{_count(len(scan.findings), 'finding')}, "
        f"{len(scan.passed)} passed, {len(scan.skipped)} skipped",
        scan=scan,
        created=now.strftime("%Y-%m-%d %H:%M UTC"),
        version=version("server-security-checker"),
    )


def render_markdown(scan: ScanResult, now: datetime) -> str:
    return _render("report.md.j2", scan, now, html=False)


def render_html(scan: ScanResult, now: datetime) -> str:
    return _render("report.html.j2", scan, now, html=True)
