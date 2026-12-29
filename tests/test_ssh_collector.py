from collections.abc import Sequence
from pathlib import Path

import pytest

from ssc.collectors.base import Unavailable
from ssc.collectors.command import CommandError, CommandOutput
from ssc.collectors.ssh import (
    CommandRunner,
    SshConfig,
    collect_ssh,
    find_sshd,
    parse_effective_config,
    read_config_files,
)

SSHD = Path("/usr/sbin/sshd")


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def replies(output: CommandOutput) -> CommandRunner:
    def run(args: Sequence[str]) -> CommandOutput:
        assert list(args) == ["/usr/sbin/sshd", "-T"]
        return output

    return run


# --- sshd -T output


def test_effective_config_is_read_as_names_and_values() -> None:
    text = "port 22\npermitrootlogin without-password\nsubsystem sftp /usr/lib/sftp-server\n"
    assert parse_effective_config(text) == {
        "port": "22",
        "permitrootlogin": "without-password",
        "subsystem": "sftp /usr/lib/sftp-server",
    }


# --- config files


@pytest.mark.parametrize(
    "line",
    [
        "PermitRootLogin no",
        "  permitrootlogin   no  ",
        "PermitRootLogin=no",
        "PermitRootLogin = no",
        'PermitRootLogin "no"',
        "PermitRootLogin no # comment",
        "PermitRootLogin\tno",
    ],
)
def test_config_line_styles(tmp_path: Path, line: str) -> None:
    config = write(tmp_path / "sshd_config", line + "\n")
    assert read_config_files(config) == {"permitrootlogin": "no"}


def test_commented_settings_are_ignored(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "#PermitRootLogin yes\n\n")
    assert read_config_files(config) == {}


def test_the_first_value_wins_as_in_sshd(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin no\nPermitRootLogin yes\n")
    assert read_config_files(config)["permitrootlogin"] == "no"


def test_settings_inside_a_match_block_are_ignored(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "Match User bob\n  PermitRootLogin yes\n")
    assert read_config_files(config) == {}


def test_match_all_ends_a_match_block(tmp_path: Path) -> None:
    text = "Match User bob\nPermitRootLogin yes\nMatch all\nPermitRootLogin no\n"
    assert read_config_files(write(tmp_path / "sshd_config", text)) == {"permitrootlogin": "no"}


def test_included_files_are_read_in_order_where_they_appear(tmp_path: Path) -> None:
    write(tmp_path / "sshd_config.d/20-b.conf", "PermitRootLogin yes\nPort 2222\n")
    write(tmp_path / "sshd_config.d/10-a.conf", "PermitRootLogin no\n")
    text = f"Include {tmp_path}/sshd_config.d/*.conf\nPermitRootLogin yes\nPort 22\n"
    settings = read_config_files(write(tmp_path / "sshd_config", text))
    assert settings == {"permitrootlogin": "no", "port": "2222"}


def test_relative_includes_start_from_the_config_folder(tmp_path: Path) -> None:
    write(tmp_path / "extra.conf", "PermitRootLogin no\n")
    config = write(tmp_path / "sshd_config", "Include extra.conf\n")
    assert read_config_files(config) == {"permitrootlogin": "no"}


def test_a_match_block_in_an_included_file_ends_with_that_file(tmp_path: Path) -> None:
    write(tmp_path / "extra.conf", "Match User bob\nPermitRootLogin yes\n")
    config = write(tmp_path / "sshd_config", "Include extra.conf\nPermitRootLogin no\n")
    assert read_config_files(config) == {"permitrootlogin": "no"}


def test_an_include_that_matches_nothing_is_fine(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "Include missing.d/*.conf\nPort 22\n")
    assert read_config_files(config) == {"port": "22"}


def test_files_that_include_each_other_do_not_loop_forever(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "Include sshd_config\n")
    with pytest.raises(ValueError, match="nested"):
        read_config_files(config)


def test_an_unreadable_drop_in_folder_is_an_error(tmp_path: Path) -> None:
    folder = tmp_path / "sshd_config.d"
    write(folder / "10.conf", "PermitRootLogin yes\n")
    config = write(tmp_path / "sshd_config", "Include sshd_config.d/*.conf\nPermitRootLogin no\n")
    folder.chmod(0)
    try:
        with pytest.raises(PermissionError):
            read_config_files(config)
    finally:
        folder.chmod(0o755)


# --- collecting


def test_sshd_is_found_only_in_the_given_folders(tmp_path: Path) -> None:
    assert find_sshd([tmp_path]) is None
    write(tmp_path / "sshd", "")
    assert find_sshd([tmp_path / "empty", tmp_path]) == tmp_path / "sshd"


def test_no_ssh_server_means_unavailable() -> None:
    result = collect_ssh(None)
    assert result == Unavailable("No SSH server (sshd) was found on this system.")


def test_the_effective_config_is_preferred(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin yes\n")
    run = replies(CommandOutput(0, "permitrootlogin no\n", ""))
    result = collect_ssh(SSHD, config, run)
    assert result == SshConfig({"permitrootlogin": "no"}, "sshd -T")


def test_files_are_the_fallback_and_the_limitation_is_noted(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin yes\n")
    run = replies(CommandOutput(1, "", "Missing privilege separation directory: /run/sshd\n"))
    result = collect_ssh(SSHD, config, run)
    assert isinstance(result, SshConfig)
    assert result.settings == {"permitrootlogin": "yes"}
    assert result.source == "configuration files"
    assert "Missing privilege separation directory" in result.notes[0]


def test_without_root_the_note_says_root_is_needed(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin yes\n")
    run = replies(CommandOutput(1, "", "sshd: no hostkeys available -- exiting.\n"))
    result = collect_ssh(SSHD, config, run, is_root=False)
    assert isinstance(result, SshConfig)
    assert "needs root" in result.notes[0]
    assert "hostkeys" not in result.notes[0]


def test_a_command_that_cannot_run_also_falls_back(tmp_path: Path) -> None:
    def run(args: Sequence[str]) -> CommandOutput:
        raise CommandError("sshd timed out")

    config = write(tmp_path / "sshd_config", "PermitRootLogin no\n")
    result = collect_ssh(SSHD, config, run)
    assert isinstance(result, SshConfig)
    assert "timed out" in result.notes[0]


def test_an_unreadable_file_means_unavailable_not_a_guess(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin no\n")
    config.chmod(0)
    run = replies(CommandOutput(1, "", "error\n"))
    result = collect_ssh(SSHD, config, run, is_root=False)
    assert isinstance(result, Unavailable)
    assert "could not be read" in result.reason
    assert "root" in result.reason
