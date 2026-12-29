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


@dataclass(frozen=True)
class EmptyPasswords:
    """Each account with an empty password and its user ID. No password data is kept."""

    users: tuple[tuple[str, int], ...]
    accounts_read: int
    incomplete: tuple[str, ...]


def collect_empty_passwords(
    passwd: Path = Path("/etc/passwd"), shadow: Path = Path("/etc/shadow")
) -> EmptyPasswords | Unavailable:
    try:
        lines = passwd.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        return Unavailable(f"{passwd} could not be read ({error.strerror}).")
    empty: dict[str, int] = {}
    in_shadow: dict[str, int] = {}
    incomplete: list[str] = []
    accounts = broken = 0
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        # Names that start with + or - are rules for a central service, not accounts
        if len(parts) < 3 or not parts[2].isdecimal() or line[0] in "+-":
            broken += 1
            continue
        accounts += 1
        if not parts[1]:
            empty[parts[0]] = min(int(parts[2]), empty.get(parts[0], int(parts[2])))
        elif parts[1] == "x":  # The password is in the shadow file
            # The same name can be used twice. Keep the more powerful one.
            in_shadow[parts[0]] = min(int(parts[2]), in_shadow.get(parts[0], int(parts[2])))
    if broken:
        incomplete.append(f"{broken} line(s) of {passwd} could not be understood")

    if in_shadow:
        try:
            lines = shadow.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            incomplete.append(f"{shadow} could not be read ({error.strerror})")
            return EmptyPasswords(tuple(empty.items()), accounts, tuple(incomplete))
        broken = 0
        missing = set(in_shadow)
        for line in lines:
            name, separator, rest = line.partition(":")
            missing.discard(name)
            if separator and rest.startswith(":") and name in in_shadow:
                empty[name] = min(in_shadow[name], empty.get(name, in_shadow[name]))
            elif line.strip() and ":" not in rest:
                broken += 1
        if broken:
            incomplete.append(f"{broken} line(s) of {shadow} could not be understood")
        if missing:
            incomplete.append(f"{len(missing)} account(s) are missing from {shadow}")
    return EmptyPasswords(tuple(empty.items()), accounts, tuple(incomplete))
