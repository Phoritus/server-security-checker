"""The rules for LNX-008."""

from pathlib import Path

import pytest

from ssc.checks.accounts import check_empty_account_passwords
from ssc.collectors.accounts import collect_empty_passwords
from ssc.models import Result, Severity, Status

ROOT = "root:x:0:0:root:/root:/bin/sh\n"
ME = "me:x:1000:1000::/home/me:/bin/sh\n"


def scan(folder: Path, passwd: str, shadow: str | None) -> Result:
    (folder / "passwd").write_text(passwd)
    if shadow is not None:
        (folder / "shadow").write_text(shadow)
    return check_empty_account_passwords(
        collect_empty_passwords(folder / "passwd", folder / "shadow")
    )


def test_set_and_locked_passwords_pass(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + ME, "root:*:1::::::\nme:$6$fake:1::::::\n")
    assert (result.id, result.status, result.severity) == ("LNX-008", Status.PASS, Severity.HIGH)


def test_an_empty_password_fails_and_the_account_is_named(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + ME, "root:!:1::::::\nme::1::::::\n")
    assert (result.status, result.severity) == (Status.FAIL, Severity.HIGH)
    assert result.evidence == ("Account with an empty password: me",)


def test_root_without_a_password_is_critical(tmp_path: Path) -> None:
    """The line from the official Alpine images with CVE-2019-5021."""
    result = scan(tmp_path, ROOT, "root:::0:::::\n")
    assert (result.status, result.severity) == (Status.FAIL, Severity.CRITICAL)


def test_an_empty_password_in_the_passwd_file_fails(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + "old::1001:1001::/:/bin/sh\n", "root:*:1::::::\n")
    assert result.status is Status.FAIL


def test_password_hashes_never_reach_the_data_or_the_report(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + "a:$1$oldhash:5:5::/:/bin/sh\n", "root:$6$newhash:1::::::\n")
    data = collect_empty_passwords(tmp_path / "passwd", tmp_path / "shadow")
    assert "hash" not in repr(data) + result.model_dump_json()


def test_a_shadow_file_that_cannot_be_read_is_skipped(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT, None)
    assert result.status is Status.SKIPPED
    assert "shadow" in " ".join(result.evidence)


def test_a_finding_without_the_shadow_file_is_still_a_failure(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + "old::1001:1001::/:/bin/sh\n", None)
    assert result.status is Status.FAIL
    assert "incomplete" in " ".join(result.evidence)


@pytest.mark.parametrize("bad", ["broken\n", "+::::::\n", "x::abc:0::/:/bin/sh\n"])
def test_a_passwd_line_that_cannot_be_read_is_never_a_pass(tmp_path: Path, bad: str) -> None:
    assert scan(tmp_path, ROOT + bad, "root:*:1::::::\n").status is Status.SKIPPED


def test_a_shadow_line_that_cannot_be_read_is_never_a_pass(tmp_path: Path) -> None:
    assert scan(tmp_path, ROOT, "root:*:1::::::\nbroken\n").status is Status.SKIPPED


def test_missing_or_empty_files_are_skipped(tmp_path: Path) -> None:
    missing = collect_empty_passwords(tmp_path / "passwd", tmp_path / "shadow")
    assert check_empty_account_passwords(missing).status is Status.SKIPPED
    assert scan(tmp_path, "", "").status is Status.SKIPPED


def test_an_account_that_is_missing_from_the_shadow_file_is_never_a_pass(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + ME, "root:*:1::::::\n")
    assert result.status is Status.SKIPPED
    assert "1 account" in " ".join(result.evidence)


def test_a_name_that_is_used_twice_counts_as_root(tmp_path: Path) -> None:
    result = scan(tmp_path, ROOT + "root:x:1000:1000::/:/bin/sh\n", "root::1::::::\n")
    assert result.severity is Severity.CRITICAL


def test_root_in_one_file_and_a_user_with_the_same_name_in_the_other_is_critical(
    tmp_path: Path,
) -> None:
    accounts = "admin::0:0::/:/bin/sh\nadmin:x:1000:1000::/:/bin/sh\n"
    assert scan(tmp_path, accounts, "admin::1::::::\n").severity is Severity.CRITICAL
