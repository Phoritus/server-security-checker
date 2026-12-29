"""Checks on file permissions."""

import stat

from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.files import FilePermissions, WritableSearch
from ssc.models import Result, Severity, Status

MAX_PATHS = 20

LNX_005 = CheckInfo(
    id="LNX-005",
    title="/etc/shadow permissions are too open",
    severity=Severity.HIGH,
    why_it_matters=(
        "/etc/shadow holds the scrambled form of every password. Anyone who can read it can try "
        "to work out the passwords on their own computer. Anyone who can change it can set a new "
        "root password."
    ),
    how_to_fix=(
        "Run 'chown root:shadow /etc/shadow' and 'chmod 640 /etc/shadow' as root. If the system "
        "has no shadow group, use 'root:root' and 'chmod 600'."
    ),
    reference="https://man7.org/linux/man-pages/man5/shadow.5.html",
)

LNX_006 = CheckInfo(
    id="LNX-006",
    title="World-writable files exist in /etc",
    severity=Severity.HIGH,
    why_it_matters=(
        "/etc controls how the system works. If any user can write there, any user or hacked "
        "program can change that behaviour, and may be able to become root."
    ),
    how_to_fix=(
        "Check what each path is for, then remove write access for other users with "
        "'chmod o-w <path>'."
    ),
    reference="https://man7.org/linux/man-pages/man1/chmod.1.html",
)


def check_shadow_permissions(shadow: FilePermissions | Unavailable) -> Result:
    if isinstance(shadow, Unavailable):
        return LNX_005.result(Status.SKIPPED, "host", shadow.reason)

    problems = []
    if shadow.uid != 0:
        problems.append("It is not owned by root.")
    if shadow.mode & stat.S_IRWXO:
        problems.append("Other users have access.")
    if shadow.mode & stat.S_IWGRP:
        problems.append("Its group can write to it.")
    if shadow.mode & stat.S_IRGRP and shadow.group not in ("root", "shadow"):
        problems.append(f"The group {shadow.group} can read it.")
    return LNX_005.result(
        Status.FAIL if problems else Status.PASS,
        "host",
        f"{shadow.path} has mode {shadow.mode:04o}, owner UID {shadow.uid}, group {shadow.group}.",
        *problems,
    )


def check_world_writable(search: WritableSearch) -> Result:
    evidence = []
    if search.paths:
        total = len(search.paths)
        shown = f", first {MAX_PATHS} shown" if total > MAX_PATHS else ""
        evidence.append(f"Paths that any user can write to: {total}{shown}")
        evidence.extend(search.paths[:MAX_PATHS])
    if search.unreadable:
        evidence.append(
            f"The search was incomplete: {search.unreadable} folder(s) or file(s) in /etc could "
            "not be read."
        )
    if search.paths:
        return LNX_006.result(Status.FAIL, "host", *evidence)
    if evidence:
        return LNX_006.result(Status.SKIPPED, "host", *evidence)
    return LNX_006.result(Status.PASS, "host", "No path in /etc can be written to by any user.")
