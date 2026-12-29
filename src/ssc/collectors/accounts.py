"""Read the accounts on this system."""

from dataclasses import dataclass
from pathlib import Path

from ssc.collectors.base import Unavailable


@dataclass(frozen=True)
class Accounts:
    """Each account's name and user ID, and how many lines could not be understood."""

    users: tuple[tuple[str, int], ...]
    unreadable_lines: int


def parse_passwd(text: str) -> Accounts:
    users: list[tuple[str, int]] = []
    unreadable = 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        try:
            users.append((parts[0], int(parts[2])))
        except (IndexError, ValueError):
            unreadable += 1
    return Accounts(tuple(users), unreadable)


def collect_accounts(path: Path = Path("/etc/passwd")) -> Accounts | Unavailable:
    try:
        return parse_passwd(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as error:
        return Unavailable(f"{path} could not be read ({error.strerror}).")
