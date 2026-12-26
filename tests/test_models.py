import pytest

from ssc.checks.base import CheckInfo
from ssc.models import ExitCode, Result, ScanResult, Severity, Status

INFO = CheckInfo("TST-001", "Test", Severity.HIGH, "why", "fix", "ref")


def make(status: Status, severity: Severity = Severity.HIGH) -> Result:
    return Result(
        id="TST-001",
        title="Test",
        status=status,
        severity=severity,
        target="host",
        evidence=("seen",),
        why_it_matters="why",
        how_to_fix="fix",
        reference="ref",
    )


def test_check_info_builds_a_result_with_its_own_severity() -> None:
    assert INFO.result(Status.FAIL, "host", "seen") == make(Status.FAIL)


def test_check_info_severity_can_be_overridden() -> None:
    result = INFO.result(Status.FAIL, "host", "seen", severity=Severity.LOW)
    assert result.severity is Severity.LOW


def test_only_failed_results_are_findings() -> None:
    failed = make(Status.FAIL)
    scan = ScanResult(results=(make(Status.PASS), failed, make(Status.SKIPPED)))
    assert scan.findings == (failed,)


def test_skipped_results_are_listed_separately() -> None:
    skipped = make(Status.SKIPPED)
    scan = ScanResult(results=(make(Status.PASS), skipped))
    assert scan.skipped == (skipped,)


@pytest.mark.parametrize(
    ("severity", "fail_on", "expected"),
    [
        (Severity.LOW, Severity.LOW, ExitCode.FINDINGS),
        (Severity.LOW, Severity.HIGH, ExitCode.OK),
        (Severity.HIGH, Severity.HIGH, ExitCode.FINDINGS),
        (Severity.CRITICAL, Severity.MEDIUM, ExitCode.FINDINGS),
        (Severity.MEDIUM, Severity.HIGH, ExitCode.OK),
    ],
)
def test_exit_code_uses_the_threshold(
    severity: Severity, fail_on: Severity, expected: ExitCode
) -> None:
    assert ScanResult(results=(make(Status.FAIL, severity),)).exit_code(fail_on) == expected


def test_some_skipped_checks_do_not_change_the_exit_code() -> None:
    scan = ScanResult(results=(make(Status.PASS), make(Status.SKIPPED)))
    assert scan.exit_code(Severity.LOW) == ExitCode.OK


def test_a_scan_where_everything_was_skipped_is_an_error() -> None:
    scan = ScanResult(results=(make(Status.SKIPPED),))
    assert scan.exit_code(Severity.LOW) == ExitCode.ERROR


def test_a_scan_with_no_results_is_an_error() -> None:
    assert ScanResult(results=()).exit_code(Severity.LOW) == ExitCode.ERROR


def test_a_tool_error_wins_over_a_finding() -> None:
    scan = ScanResult(results=(make(Status.FAIL),), errors=("broken",))
    assert scan.exit_code(Severity.LOW) == ExitCode.ERROR
