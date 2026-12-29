"""The rules for LNX-001. The setting's name in `ssh.settings` is "permitrootlogin"."""

import pytest

from ssc.checks.ssh import check_root_login
from ssc.collectors.base import Unavailable
from ssc.collectors.ssh import SshConfig
from ssc.models import Severity, Status


def effective(value: str) -> SshConfig:
    return SshConfig({"permitrootlogin": value}, "sshd -T")


def test_no_passes() -> None:
    result = check_root_login(effective("no"))
    assert (result.id, result.target, result.status) == ("LNX-001", "host", Status.PASS)


def test_yes_is_a_high_finding() -> None:
    result = check_root_login(effective("yes"))
    assert (result.status, result.severity) == (Status.FAIL, Severity.HIGH)


@pytest.mark.parametrize("value", ["prohibit-password", "without-password", "forced-commands-only"])
def test_key_only_login_is_a_low_finding(value: str) -> None:
    result = check_root_login(effective(value))
    assert (result.status, result.severity) == (Status.FAIL, Severity.LOW)


@pytest.mark.parametrize(("value", "status"), [("NO", Status.PASS), ("Yes", Status.FAIL)])
def test_letter_case_does_not_matter(value: str, status: Status) -> None:
    assert check_root_login(effective(value)).status is status


def test_evidence_shows_the_value_and_where_it_came_from() -> None:
    evidence = " ".join(check_root_login(effective("yes")).evidence)
    assert "yes" in evidence
    assert "sshd -T" in evidence


def test_evidence_includes_the_collector_notes() -> None:
    ssh = SshConfig({"permitrootlogin": "no"}, "configuration files", ("Defaults are unknown.",))
    assert "Defaults are unknown." in check_root_login(ssh).evidence


def test_unavailable_data_is_skipped_with_the_reason() -> None:
    result = check_root_login(Unavailable("No SSH server"))
    assert result.status is Status.SKIPPED
    assert result.evidence == ("No SSH server",)


def test_a_missing_setting_is_skipped_not_guessed() -> None:
    result = check_root_login(SshConfig({}, "configuration files"))
    assert result.status is Status.SKIPPED
    assert result.evidence


def test_an_unknown_value_is_skipped_not_passed() -> None:
    result = check_root_login(effective("maybe"))
    assert result.status is Status.SKIPPED
    assert "maybe" in " ".join(result.evidence)
