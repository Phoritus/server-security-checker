"""The rules for LNX-002 and LNX-003."""

from collections.abc import Callable

import pytest

from ssc.checks.ssh import check_empty_passwords, check_password_login
from ssc.collectors.base import Unavailable
from ssc.collectors.ssh import SshConfig, parse_effective_config
from ssc.models import Result, Severity, Status


def login(password: str, keyboard: str, pam: str) -> SshConfig:
    settings = {
        "passwordauthentication": password,
        "kbdinteractiveauthentication": keyboard,
        "usepam": pam,
    }
    return SshConfig({k: v for k, v in settings.items() if v}, "sshd -T", ("A note.",))


@pytest.mark.parametrize(
    ("password", "keyboard", "pam", "status"),
    [
        ("yes", "no", "no", Status.FAIL),
        ("YES", "", "", Status.FAIL),
        ("no", "no", "yes", Status.PASS),
        ("no", "yes", "no", Status.PASS),
        ("no", "yes", "yes", Status.FAIL),
        ("no", "yes", "", Status.SKIPPED),
        ("no", "", "yes", Status.SKIPPED),
        ("", "no", "no", Status.SKIPPED),
        ("maybe", "no", "no", Status.SKIPPED),
    ],
)
def test_password_login(password: str, keyboard: str, pam: str, status: Status) -> None:
    result = check_password_login(login(password, keyboard, pam))
    assert (result.id, result.status, result.severity) == ("LNX-002", status, Severity.MEDIUM)
    assert "A note." in result.evidence


def test_the_old_name_for_keyboard_interactive_is_understood() -> None:
    settings = parse_effective_config(
        "passwordauthentication no\nchallengeresponseauthentication yes\nusepam yes\n"
    )
    assert check_password_login(SshConfig(settings, "sshd -T")).status is Status.FAIL


@pytest.mark.parametrize(
    ("value", "status"),
    [("yes", Status.FAIL), ("Yes", Status.FAIL), ("no", Status.PASS), ("maybe", Status.SKIPPED)],
)
def test_empty_passwords(value: str, status: Status) -> None:
    result = check_empty_passwords(SshConfig({"permitemptypasswords": value}, "sshd -T"))
    assert (result.id, result.status, result.severity) == ("LNX-003", status, Severity.HIGH)
    assert value in result.evidence[0]


def test_a_missing_setting_is_skipped() -> None:
    assert check_empty_passwords(SshConfig({}, "configuration files")).status is Status.SKIPPED


@pytest.mark.parametrize("check", [check_password_login, check_empty_passwords])
def test_unavailable_settings_are_skipped(
    check: Callable[[SshConfig | Unavailable], Result],
) -> None:
    result = check(Unavailable("No SSH server"))
    assert (result.status, result.evidence) == (Status.SKIPPED, ("No SSH server",))
