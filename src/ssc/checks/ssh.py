"""Checks on the SSH server's settings."""

from ssc.checks.base import CheckInfo
from ssc.collectors.ssh import SshConfig, Unavailable
from ssc.models import Result, Severity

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

    Written by the project owner. See tests/test_lnx_001.py for the rules.
    """
    raise NotImplementedError("LNX-001 is not written yet")
