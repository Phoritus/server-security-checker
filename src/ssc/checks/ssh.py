"""Checks on the SSH server's settings."""

from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.ssh import SshConfig
from ssc.models import Result, Severity, Status

LNX_001 = CheckInfo(
    id="LNX-001",
    title="SSH allows direct root login",
    severity=Severity.HIGH,
    why_it_matters=(
        "Root can do anything on the system, and every attacker knows the username. "
        "Direct root logins also hide which person made a change."
    ),
    how_to_fix=(
        "First make sure a named user can log in and use sudo. Then set 'PermitRootLogin no' "
        "in the SSH server configuration and reload the SSH service."
    ),
    reference="https://man.openbsd.org/sshd_config#PermitRootLogin",
)


LNX_002 = CheckInfo(
    id="LNX-002",
    title="SSH allows password authentication",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "Attackers try huge lists of common and leaked passwords against SSH servers. "
        "A key cannot be guessed that way."
    ),
    how_to_fix=(
        "First make sure every user can log in with an SSH key. Then set "
        "'PasswordAuthentication no' and 'KbdInteractiveAuthentication no' in the SSH server "
        "configuration and reload the SSH service."
    ),
    reference="https://man.openbsd.org/sshd_config#PasswordAuthentication",
)

LNX_003 = CheckInfo(
    id="LNX-003",
    title="SSH allows empty passwords",
    severity=Severity.HIGH,
    why_it_matters=(
        "If any account has an empty password, anyone who knows its name can log in to it."
    ),
    how_to_fix=(
        "Set 'PermitEmptyPasswords no' in the SSH server configuration and reload the SSH "
        "service. Then give a password to any account without one, or lock it."
    ),
    reference="https://man.openbsd.org/sshd_config#PermitEmptyPasswords",
)


def check_root_login(ssh: SshConfig | Unavailable) -> Result:
    """Decide whether root can log in directly over SSH.

    Started by the project owner, finished by Claude. See tests/test_lnx_001.py for the rules.
    """
    if isinstance(ssh, Unavailable):
        return LNX_001.result(Status.SKIPPED, "host", ssh.reason)

    evidence = (_describe(ssh, "PermitRootLogin"), *ssh.notes)
    match _value(ssh, "PermitRootLogin"):
        case "no":
            return LNX_001.result(Status.PASS, "host", *evidence)
        case "yes":
            return LNX_001.result(Status.FAIL, "host", *evidence)
        case "prohibit-password" | "without-password" | "forced-commands-only":
            return LNX_001.result(Status.FAIL, "host", *evidence, severity=Severity.LOW)
        case _:
            return LNX_001.result(Status.SKIPPED, "host", *evidence)


def check_password_login(ssh: SshConfig | Unavailable) -> Result:
    """Decide whether a password is enough to log in.

    There are two ways in: plain password login, and keyboard-interactive login, which asks
    for a password when PAM is on.
    """
    if isinstance(ssh, Unavailable):
        return LNX_002.result(Status.SKIPPED, "host", ssh.reason)

    names = ("PasswordAuthentication", "KbdInteractiveAuthentication", "UsePAM")
    password, keyboard, pam = (_value(ssh, name) for name in names)
    if password == "yes" or (keyboard, pam) == ("yes", "yes"):  # noqa: S105  # nosec B105
        status = Status.FAIL
    elif password == "no" and "no" in (keyboard, pam):  # noqa: S105  # nosec B105
        status = Status.PASS
    else:
        status = Status.SKIPPED
    return LNX_002.result(status, "host", *(_describe(ssh, name) for name in names), *ssh.notes)


def check_empty_passwords(ssh: SshConfig | Unavailable) -> Result:
    if isinstance(ssh, Unavailable):
        return LNX_003.result(Status.SKIPPED, "host", ssh.reason)

    statuses = {"yes": Status.FAIL, "no": Status.PASS}
    status = statuses.get(_value(ssh, "PermitEmptyPasswords"), Status.SKIPPED)
    return LNX_003.result(status, "host", _describe(ssh, "PermitEmptyPasswords"), *ssh.notes)


def _value(ssh: SshConfig, name: str) -> str:
    """The setting in lower case, or an empty string when it is missing."""
    return ssh.settings.get(name.lower(), "").lower()


def _describe(ssh: SshConfig, name: str) -> str:
    value = ssh.settings.get(name.lower())
    if value is None:
        return f"{name} was not found in {ssh.source}."
    return f"{name} is {value} (from {ssh.source})"
