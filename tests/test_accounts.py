"""The rules for LNX-004."""

from pathlib import Path

import pytest

from ssc.checks.accounts import check_extra_root_accounts
from ssc.collectors.accounts import Accounts, collect_accounts, parse_passwd
from ssc.collectors.base import Unavailable
from ssc.models import Severity, Status

ROOT = "root:x:0:0:root:/root:/bin/bash\n"
USER = "me:x:1000:1000:Me:/home/me:/bin/bash\n"


def test_only_root_has_uid_0_passes() -> None:
    result = check_extra_root_accounts(parse_passwd(ROOT + USER))
    assert (result.id, result.status, result.severity) == (
        "LNX-004",
        Status.PASS,
        Severity.CRITICAL,
    )


@pytest.mark.parametrize("uid", ["0", "00"])
def test_another_account_with_uid_0_fails_and_is_named(uid: str) -> None:
    result = check_extra_root_accounts(parse_passwd(f"{ROOT}{USER}toor:x:{uid}:0::/:/bin/sh\n"))
    assert result.status is Status.FAIL
    assert "toor" in " ".join(result.evidence)
    assert "me" not in " ".join(result.evidence).split()


@pytest.mark.parametrize("bad", ["broken line\n", "x:x:abc:0::/:/bin/sh\n", "+::::::\n"])
def test_a_line_that_cannot_be_read_is_never_a_pass(bad: str) -> None:
    result = check_extra_root_accounts(parse_passwd(ROOT + bad))
    assert result.status is Status.SKIPPED
    assert "1 line" in " ".join(result.evidence)


def test_a_finding_in_a_partly_read_file_says_the_search_was_incomplete() -> None:
    result = check_extra_root_accounts(parse_passwd(ROOT + "toor:x:0:0::/:/bin/sh\nbroken\n"))
    assert result.status is Status.FAIL
    assert "incomplete" in " ".join(result.evidence)


def test_blank_lines_and_comments_are_ignored() -> None:
    assert parse_passwd(f"{ROOT}\n# note\n") == Accounts((("root", 0),), 0)


def test_an_empty_file_is_skipped() -> None:
    assert check_extra_root_accounts(parse_passwd("")).status is Status.SKIPPED


def test_a_missing_file_is_skipped_with_the_reason(tmp_path: Path) -> None:
    data = collect_accounts(tmp_path / "passwd")
    assert isinstance(data, Unavailable)
    assert check_extra_root_accounts(data).evidence == (data.reason,)
