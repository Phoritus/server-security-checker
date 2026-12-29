"""Checks on the SSH server's settings."""

from ssc.checks.base import CheckInfo
from ssc.collectors.ssh import SshConfig, Unavailable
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


def check_root_login(ssh: SshConfig | Unavailable) -> Result:
    """Decide whether root can log in directly over SSH.

    Started by the project owner, finished by Claude. See tests/test_lnx_001.py for the rules.
    """
    if isinstance(ssh, Unavailable):
        return LNX_001.result(Status.SKIPPED, "host", ssh.reason)

    value = ssh.settings.get("permitrootlogin")
    if value is None:
        return LNX_001.result(
            Status.SKIPPED, "host", f"PermitRootLogin was not found in {ssh.source}.", *ssh.notes
        )

    evidence = (f"PermitRootLogin is {value} (from {ssh.source})", *ssh.notes)
    match value.lower():
        case "no":
            return LNX_001.result(Status.PASS, "host", *evidence)
        case "yes":
            return LNX_001.result(Status.FAIL, "host", *evidence)
        case "prohibit-password" | "without-password" | "forced-commands-only":
            return LNX_001.result(Status.FAIL, "host", *evidence, severity=Severity.LOW)
        case _:
            return LNX_001.result(Status.SKIPPED, "host", *evidence)
