"""Read the SSH server's settings."""

import os
import re
import shlex
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ssc.collectors.command import CommandError, CommandOutput, run_command

CommandRunner = Callable[[Sequence[str]], CommandOutput]

# Fixed system folders, not PATH: a scan often runs as root, so it must not pick up
# a program that another user placed on PATH.
SSHD_FOLDERS = (Path("/usr/sbin"), Path("/usr/local/sbin"), Path("/sbin"))
MAX_INCLUDE_DEPTH = 16  # The same limit sshd uses
# An old name that sshd still accepts, and its current name
RENAMED = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
SETTING_LINE = re.compile(r"\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)")


@dataclass(frozen=True)
class Unavailable:
    """Data that could not be read, and why."""

    reason: str


@dataclass(frozen=True)
class SshConfig:
    """SSH server settings.

    Setting names are lower case. Values are kept as written.
    """

    settings: dict[str, str]
    source: str
    notes: tuple[str, ...] = field(default=())


def find_sshd(folders: Sequence[Path] = SSHD_FOLDERS) -> Path | None:
    for folder in folders:
        if (folder / "sshd").is_file():
            return folder / "sshd"
    return None


def _current_name(name: str) -> str:
    return RENAMED.get(name.lower(), name.lower())


def parse_effective_config(text: str) -> dict[str, str]:
    """Read the output of `sshd -T`: one lower-case name and its value per line."""
    settings: dict[str, str] = {}
    for line in text.splitlines():
        name, _, value = line.strip().partition(" ")
        if name:
            settings.setdefault(_current_name(name), value.strip())
    return settings


def read_config_files(path: Path) -> dict[str, str]:
    """Read global settings from sshd_config and its included files.

    Like sshd, keep the first value of each setting. Settings inside Match blocks apply
    only to some users or addresses, so they are left out.
    """
    settings: dict[str, str] = {}
    for name, value in _global_settings(path, path.parent, depth=0):
        settings.setdefault(name, value)
    return settings


def _global_settings(path: Path, base: Path, depth: int) -> Iterator[tuple[str, str]]:
    if depth > MAX_INCLUDE_DEPTH:
        raise ValueError("Include files are nested too deeply")
    in_match_block = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        found = SETTING_LINE.fullmatch(line)
        if not found:
            continue
        name = _current_name(found[1])
        value = re.sub(r"(^|\s+)#.*$", "", found[2]).strip()
        if name == "match":
            in_match_block = value.lower() != "all"
        elif in_match_block:
            continue
        elif name == "include":
            for pattern in _split_words(value):
                for included in _matching_files(base / pattern):
                    yield from _global_settings(included, base, depth + 1)
        else:
            yield name, value.strip('"')


def _split_words(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:  # Unbalanced quotes
        return value.split()


def _matching_files(pattern: Path) -> list[Path]:
    """List files matching an Include pattern, in the order sshd reads them.

    Listing the folder first matters: glob treats a folder it cannot read as empty, which
    would hide settings instead of reporting that they are unknown.
    """
    if not pattern.parent.is_dir():
        return []
    os.listdir(pattern.parent)
    return sorted(pattern.parent.glob(pattern.name))


def collect_ssh(
    sshd: Path | None,
    config: Path = Path("/etc/ssh/sshd_config"),
    run: CommandRunner = run_command,
    is_root: bool = True,
) -> SshConfig | Unavailable:
    """Get the effective settings from `sshd -T`, or fall back to the config files."""
    if sshd is None:
        return Unavailable("No SSH server (sshd) was found on this system.")

    try:
        output = run([str(sshd), "-T"])
        if output.returncode == 0:
            return SshConfig(parse_effective_config(output.stdout), "sshd -T")
        problem = (output.stderr.strip().splitlines() or ["unknown error"])[-1]
    except CommandError as error:
        problem = str(error)
    if not is_root:
        # sshd's own message here is misleading: it says there are no host keys.
        problem = "it needs root"

    try:
        settings = read_config_files(config)
    except (OSError, ValueError) as error:
        reason = error.strerror if isinstance(error, OSError) else str(error)
        hint = "" if is_root else " Root access may be needed."
        return Unavailable(
            f"sshd -T failed ({problem}) and its configuration could not be read ({reason}).{hint}"
        )
    note = f"Read from configuration files because sshd -T failed: {problem}. Defaults are unknown."
    return SshConfig(settings, "configuration files", (note,))
