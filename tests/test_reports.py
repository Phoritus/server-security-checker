from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from ssc.checks.base import CheckInfo
from ssc.models import ScanResult, Severity, Status
from ssc.reporters.document import render_html, render_markdown

NOW = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
LOW = CheckInfo("TST-001", "Small problem", Severity.LOW, "low why", "low fix", "https://a.example")
BIG = CheckInfo(
    "TST-002", "Big problem", Severity.CRITICAL, "big why", "big fix", "https://b.example"
)
SCAN = ScanResult(
    results=(
        LOW.result(Status.FAIL, "host", "low seen"),
        BIG.result(Status.FAIL, "web (running)", "web seen"),
        BIG.result(Status.FAIL, "db (running)", "db seen"),
        LOW.result(Status.SKIPPED, "web (running)", "needs root"),
        BIG.result(Status.PASS, "host", "fine"),
    ),
    errors=("Docker broke.",),
    notes=("A note.",),
)
Renderer = Callable[[ScanResult, datetime], str]
RENDERERS: list[Renderer] = [render_markdown, render_html]


@pytest.mark.parametrize("render", RENDERERS)
def test_the_most_serious_problem_comes_first(render: Renderer) -> None:
    text = render(SCAN, NOW)
    assert text.index("Big problem") < text.index("Small problem")


@pytest.mark.parametrize("render", RENDERERS)
def test_a_report_contains_everything_the_reader_needs(render: Renderer) -> None:
    text = render(SCAN, NOW)
    for part in (
        "2026-01-02 03:04 UTC",
        "big why",
        "big fix",
        "https://b.example",
        "web seen",
        "db seen",
        "needs root",
        "Docker broke.",
        "A note.",
        "3 findings",
        "1 passed",
        "1 skipped",
        "not an official score",
    ):
        assert part in text


@pytest.mark.parametrize("render", RENDERERS)
def test_a_problem_on_many_targets_is_explained_once(render: Renderer) -> None:
    assert render(SCAN, NOW).count("big why") == 1


@pytest.mark.parametrize("render", RENDERERS)
def test_a_scan_that_checked_nothing_does_not_look_safe(render: Renderer) -> None:
    scan = ScanResult(results=(LOW.result(Status.SKIPPED, "host", "needs root"),))
    assert "No problems were found" not in render(scan, NOW)
    assert "Nothing could be checked" in render(scan, NOW)


@pytest.mark.parametrize("render", RENDERERS)
def test_no_findings_with_skipped_checks_says_the_answer_is_not_complete(render: Renderer) -> None:
    passed = BIG.result(Status.PASS, "host", "fine")
    skipped = LOW.result(Status.SKIPPED, "host", "needs root")
    assert "could not be checked" in render(ScanResult(results=(passed, skipped)), NOW)
    assert "could not be checked" not in render(ScanResult(results=(passed,)), NOW)


def scan_of(text: str) -> ScanResult:
    return ScanResult(
        results=(BIG.result(Status.FAIL, text, text), BIG.result(Status.SKIPPED, text, text)),
        errors=(text,),
    )


@pytest.mark.parametrize("render", RENDERERS)
def test_scanned_text_cannot_add_html(render: Renderer) -> None:
    text = render(scan_of("<script>alert(1)</script>"), NOW)
    assert "<script" not in text


def test_scanned_text_cannot_add_markdown() -> None:
    text = render_markdown(scan_of("a\n# Fake heading\n[x](http://evil) `b` **c** |"), NOW)
    assert "\n# Fake" not in text
    assert "[x](" not in text
    assert " `b`" not in text
    assert " **c**" not in text


@pytest.mark.parametrize("render", RENDERERS)
def test_control_characters_are_removed(render: Renderer) -> None:
    assert "\x1b" not in render(scan_of("\x1b[2J"), NOW)


def test_html_needs_no_other_file() -> None:
    text = render_html(SCAN, NOW)
    for part in ("<script", "<link", "src=", "@import", "url("):
        assert part not in text


def test_markdown_advice_keeps_text_in_angle_brackets() -> None:
    info = CheckInfo("TST-003", "Title", Severity.LOW, "why", "chmod o-w <path>", "ref")
    scan = ScanResult(results=(info.result(Status.FAIL, "host", "seen"),))
    assert "chmod o-w &lt;path&gt;" in render_markdown(scan, NOW)


@pytest.mark.parametrize("render", RENDERERS)
def test_the_headline_counts_only_when_there_are_several(render: Renderer) -> None:
    assert "Start with the 2 critical findings" in render(SCAN, NOW)
    one = ScanResult(results=(LOW.result(Status.FAIL, "host", "seen"),))
    assert "Start with the low finding" in render(one, NOW)
