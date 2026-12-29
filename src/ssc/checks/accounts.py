"""Checks on the accounts of the system."""

from ssc.checks.base import CheckInfo
from ssc.collectors.accounts import Accounts, EmptyPasswords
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

LNX_008 = CheckInfo(
    id="LNX-008",
    title="An account has an empty password",
    severity=Severity.HIGH,
    why_it_matters=(
        "Anyone who knows the name of the account may be able to become that user without a "
        "password. If the account is root, that gives full control of the system."
    ),
    how_to_fix=(
        "Lock the account with 'sudo passwd -l NAME', or give it a password with "
        "'sudo passwd NAME'. In a container image, use a newer version of the base image."
    ),
    reference="https://man7.org/linux/man-pages/man5/shadow.5.html",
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


def check_empty_account_passwords(passwords: EmptyPasswords | Unavailable) -> Result:
    if isinstance(passwords, Unavailable):
        return LNX_008.result(Status.SKIPPED, "host", passwords.reason)

    evidence = [f"Account with an empty password: {name}" for name, _ in passwords.users]
    if passwords.incomplete:
        evidence.append(f"The search was incomplete: {'; '.join(passwords.incomplete)}.")
    if passwords.users:
        is_root = any(uid == 0 for _, uid in passwords.users)
        severity = Severity.CRITICAL if is_root else Severity.HIGH
        return LNX_008.result(Status.FAIL, "host", *evidence, severity=severity)
    if evidence:
        return LNX_008.result(Status.SKIPPED, "host", *evidence)
    if not passwords.accounts_read:
        return LNX_008.result(Status.SKIPPED, "host", "/etc/passwd lists no accounts.")
    return LNX_008.result(Status.PASS, "host", "No account has an empty password.")
