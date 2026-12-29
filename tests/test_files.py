"""The rules for LNX-005 and LNX-006."""

import os
from pathlib import Path

import pytest

from ssc.checks.files import check_shadow_permissions, check_world_writable
from ssc.collectors.base import Unavailable
from ssc.collectors.files import (
    FilePermissions,
    WritableSearch,
    collect_permissions,
    find_world_writable,
)
from ssc.models import Severity, Status


@pytest.mark.parametrize(
    ("uid", "group", "mode", "status"),
    [
        (0, "shadow", 0o640, Status.PASS),
        (0, "root", 0o640, Status.PASS),
        (0, "root", 0o600, Status.PASS),
        (0, "root", 0o000, Status.PASS),
        (0, "users", 0o600, Status.PASS),
        (0, "users", 0o640, Status.FAIL),
        (0, "shadow", 0o660, Status.FAIL),
        (0, "shadow", 0o644, Status.FAIL),
        (0, "shadow", 0o642, Status.FAIL),
        (1000, "shadow", 0o640, Status.FAIL),
    ],
)
def test_shadow_permissions(uid: int, group: str, mode: int, status: Status) -> None:
    result = check_shadow_permissions(FilePermissions("/etc/shadow", uid, group, mode))
    assert (result.id, result.status, result.severity) == ("LNX-005", status, Severity.HIGH)
    assert f"{mode:04o}" in result.evidence[0]


def test_real_permissions_are_read(tmp_path: Path) -> None:
    path = tmp_path / "shadow"
    path.touch()
    path.chmod(0o604)
    data = collect_permissions(path)
    assert isinstance(data, FilePermissions)
    assert (data.uid, data.mode) == (os.getuid(), 0o604)


def test_a_missing_file_is_skipped(tmp_path: Path) -> None:
    data = collect_permissions(tmp_path / "shadow")
    assert isinstance(data, Unavailable)
    assert check_shadow_permissions(data).status is Status.SKIPPED


@pytest.fixture
def etc(tmp_path: Path) -> Path:
    folder = tmp_path / "etc"
    folder.mkdir(mode=0o755)
    (folder / "safe").touch(mode=0o644)
    return folder


def test_a_clean_folder_passes(etc: Path) -> None:
    result = check_world_writable(find_world_writable(etc))
    assert (result.id, result.status, result.severity) == ("LNX-006", Status.PASS, Severity.HIGH)


def test_a_writable_file_in_a_subfolder_is_found(etc: Path) -> None:
    (etc / "sub").mkdir(mode=0o755)
    (etc / "sub" / "bad").touch()
    (etc / "sub" / "bad").chmod(0o666)
    result = check_world_writable(find_world_writable(etc))
    assert result.status is Status.FAIL
    assert str(etc / "sub" / "bad") in result.evidence


@pytest.mark.parametrize("mode", [0o777, 0o1777])
def test_a_writable_folder_fails_even_with_the_sticky_bit(etc: Path, mode: int) -> None:
    (etc / "shared").mkdir()
    (etc / "shared").chmod(mode)
    assert find_world_writable(etc).paths == (str(etc / "shared"),)


def test_the_top_folder_itself_is_checked(etc: Path) -> None:
    etc.chmod(0o777)
    assert find_world_writable(etc).paths == (str(etc),)


def test_symbolic_links_are_ignored_and_not_followed(etc: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "bad").touch()
    (outside / "bad").chmod(0o666)
    (etc / "link").symlink_to(outside)
    (etc / "broken").symlink_to("nowhere")
    assert find_world_writable(etc) == WritableSearch((), 0)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read every folder")
def test_an_unreadable_folder_is_never_a_pass(etc: Path) -> None:
    (etc / "private").mkdir(mode=0o000)
    result = check_world_writable(find_world_writable(etc))
    (etc / "private").chmod(0o755)
    assert result.status is Status.SKIPPED
    assert "1 folder" in " ".join(result.evidence)


def test_a_missing_folder_is_never_a_pass(tmp_path: Path) -> None:
    assert check_world_writable(find_world_writable(tmp_path / "no")).status is Status.SKIPPED


def test_a_finding_in_a_partial_search_says_so() -> None:
    result = check_world_writable(WritableSearch(("/etc/bad",), 2))
    assert result.status is Status.FAIL
    assert "incomplete" in " ".join(result.evidence)


def test_a_long_list_is_capped_and_the_total_is_shown() -> None:
    paths = tuple(f"/etc/{n:03}" for n in range(25))
    evidence = check_world_writable(WritableSearch(paths, 0)).evidence
    assert "25" in evidence[0]
    assert evidence[1:21] == paths[:20]
    assert "/etc/020" not in evidence


def test_a_name_that_is_not_utf8_can_be_reported(etc: Path) -> None:
    raw = os.fsencode(etc) + b"/bad\xff"
    os.close(os.open(raw, os.O_CREAT))
    os.chmod(raw, 0o666)  # noqa: S103 - the unsafe permission is what the test looks for
    result = check_world_writable(find_world_writable(etc))
    assert "bad\ufffd" in result.model_dump_json()
