"""Checks on the accounts of the system."""

from ssc.checks.base import CheckInfo
from ssc.collectors.accounts import Accounts
from ssc.collectors.base import Unavailable
from ssc.models import Result, Severity, Status

LNX_004 = CheckInfo(
    id="LNX-004",
    title="An account other than root has UID 0",
    severity=Severity.CRITICAL,
    why_it_matters=(
        "Linux decides who is root by the number 0, not by the name. Another account with UID 0 "
        "has full control of the system and is a common way to hide a back door."
    ),
    how_to_fix=(
        "Find out who created the account and why. If it is not needed, remove it. If it is, "
        "give it its own UID and let it use sudo."
    ),
    reference="https://man7.org/linux/man-pages/man5/passwd.5.html",
)


def check_extra_root_accounts(accounts: Accounts | Unavailable) -> Result:
    if isinstance(accounts, Unavailable):
        return LNX_004.result(Status.SKIPPED, "host", accounts.reason)

    extra = [name for name, uid in accounts.users if uid == 0 and name != "root"]
    evidence = [f"Account with UID 0: {name}" for name in extra]
    if accounts.unreadable_lines:
        evidence.append(
            f"The search was incomplete: {accounts.unreadable_lines} line(s) of /etc/passwd "
            "could not be understood."
        )
    if extra:
        return LNX_004.result(Status.FAIL, "host", *evidence)
    if evidence:
        return LNX_004.result(Status.SKIPPED, "host", *evidence)
    if not accounts.users:
        return LNX_004.result(Status.SKIPPED, "host", "/etc/passwd lists no accounts.")
    return LNX_004.result(Status.PASS, "host", "Only root has UID 0.")
