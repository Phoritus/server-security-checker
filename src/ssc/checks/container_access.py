"""Checks on how much power a container has over its host."""

import posixpath
import re

from ssc.checks.base import CheckInfo
from ssc.collectors.docker import Container
from ssc.models import Result, Severity, Status

DKR_001 = CheckInfo(
    id="DKR-001",
    title="Container runs as root",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "If an attacker takes over the program in the container, they are root inside it. That "
        "makes it easier to change the container and to break out to the host."
    ),
    how_to_fix=(
        "Create a normal user in the image and select it with 'USER' in the Dockerfile, or set "
        "'user:' in the Compose file."
    ),
    reference="https://docs.docker.com/build/building/best-practices/#user",
)

DKR_002 = CheckInfo(
    id="DKR-002",
    title="Container runs in privileged mode",
    severity=Severity.CRITICAL,
    why_it_matters=(
        "Privileged mode switches off most of the walls between a container and its host. Root "
        "in the container can easily take control of the host."
    ),
    how_to_fix=(
        "Remove '--privileged' or 'privileged: true'. If the program needs one special right, "
        "add only that capability or device."
    ),
    reference="https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities",
)

DKR_003 = CheckInfo(
    id="DKR-003",
    title="Docker socket is mounted inside a container",
    severity=Severity.CRITICAL,
    why_it_matters=(
        "The Docker socket is the control panel for Docker. A program that can reach it can "
        "start a new container with full access to the host. A read-only mount does not help, "
        "because commands can still be sent through it."
    ),
    how_to_fix=(
        "Remove the mount. If the program must talk to Docker, put a proxy between them that "
        "allows only the requests it needs."
    ),
    reference="https://docs.docker.com/engine/security/#docker-daemon-attack-surface",
)

DKR_004 = CheckInfo(
    id="DKR-004",
    title="Container uses the host network",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "The container shares the network of the host. It can reach services that the host "
        "offers only to itself, and every port it opens is open on the host."
    ),
    how_to_fix=(
        "Remove '--network host' or 'network_mode: host', and publish only the ports you need."
    ),
    reference="https://docs.docker.com/engine/network/drivers/host/",
)

DKR_006 = CheckInfo(
    id="DKR-006",
    title="Risky Linux capabilities are added",
    severity=Severity.HIGH,
    why_it_matters=(
        "Capabilities are pieces of root's power. Some of them are enough to control the host "
        "or to watch other programs."
    ),
    how_to_fix=(
        "Remove the capability from '--cap-add' or 'cap_add:'. If the program fails without it, "
        "look for a narrower one."
    ),
    reference="https://man7.org/linux/man-pages/man7/capabilities.7.html",
)

DKR_009 = CheckInfo(
    id="DKR-009",
    title="Container shares the process list of the host",
    severity=Severity.HIGH,
    why_it_matters=(
        "The container can see every program on the host. As root it can also stop them, and "
        "with a little more power it can read their memory and passwords."
    ),
    how_to_fix=(
        "Remove '--pid host' or 'pid: host'. Monitoring tools may need it: run them as a normal "
        "user, and only on hosts where you accept the risk."
    ),
    reference="https://docs.docker.com/engine/containers/run/#pid-settings---pid",
)

DKR_010 = CheckInfo(
    id="DKR-010",
    title="Security filters of a container are switched off",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "Docker normally blocks dangerous requests to the kernel with seccomp, and access to "
        "sensitive files with AppArmor. Without them, a mistake in the program or the kernel is "
        "easier to use to break out."
    ),
    how_to_fix=(
        "Remove 'seccomp=unconfined' and 'apparmor=unconfined' from '--security-opt' or "
        "'security_opt:'. If the program needs a blocked request, write a profile that allows "
        "only that one."
    ),
    reference="https://docs.docker.com/engine/security/seccomp/",
)

DKR_011 = CheckInfo(
    id="DKR-011",
    title="Sensitive host path is mounted inside a container",
    severity=Severity.HIGH,
    why_it_matters=(
        "The path holds secrets or controls the host. If the container can write to it, an "
        "attacker can take over the host, for example by adding a login key or a scheduled job. "
        "If it can only read, the attacker can still collect secrets."
    ),
    how_to_fix=(
        "Mount only the file or folder that the program needs, and add ':ro' if it only reads."
    ),
    reference="https://docs.docker.com/engine/storage/bind-mounts/",
)

RISKY_CAPABILITIES = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "SYS_MODULE",
        "SYS_PTRACE",
        "SYS_RAWIO",
        "DAC_READ_SEARCH",
        "NET_ADMIN",
        "BPF",
    }
)

SOCKET = re.compile(r"(/var)?/run(/user/\d+)?/docker\.sock")
FOLDER_ABOVE_SOCKET = re.compile(r"/|/var|(/var)?/run(/user(/\d+)?)?")

# Host paths that hold secrets, or control containers. A read-only mount is a problem too.
SECRET_PATH = re.compile(
    r"/|/etc|/root|/home(/[^/]+)?|/proc|/var|/var/lib"
    r"|/var/lib/docker(/containers)?"
    r"|/etc/g?shadow-?|/etc/ssh|/etc/ssl/private(/.*)?"
    r"|(/root|/home/[^/]+)/\.(ssh|aws|kube|docker|gnupg)(/.*)?"
    r"|(/var)?/run/(containerd(/containerd\.sock)?|crio(/crio\.sock)?|podman(/podman\.sock)?)"
    r"|(/var)?/run/user/\d+/podman(/podman\.sock)?"
)
# Host paths that decide what the host runs. Only a writable mount is a problem.
CONTROL_PATH = re.compile(
    r"/dev|/usr|(/boot|/sys|/proc/sys)(/.*)?"
    r"|(/usr(/local)?)?/(s?bin|lib|lib32|lib64)"
    r"|(/usr(/local)?)?/s?bin/.*|(/usr)?/lib/modules(/.*)?"
    r"|/etc/(cron[^/]*|sudoers(\.d)?|systemd|pam\.d|profile\.d|passwd|ld\.so\.preload)(/.*)?"
    r"|/var/spool/cron(/.*)?"
)


def check_root_user(container: Container) -> Result:
    if container.user is None:
        return DKR_001.result(Status.SKIPPED, container.target, "Docker did not report the user.")
    user = container.user.partition(":")[0]
    is_root = user in ("", "root") or (user.isdecimal() and int(user) == 0)
    shown = container.user or "not set, which means root"
    return DKR_001.result(
        Status.FAIL if is_root else Status.PASS, container.target, f"User: {shown}"
    )


def check_privileged(container: Container) -> Result:
    if container.privileged is None:
        return DKR_002.result(
            Status.SKIPPED, container.target, "Docker did not report the privileged setting."
        )
    if container.privileged:
        return DKR_002.result(Status.FAIL, container.target, "Privileged mode is on.")
    return DKR_002.result(Status.PASS, container.target, "Privileged mode is off.")


def check_docker_socket(container: Container) -> Result:
    if container.mounts is None:
        return DKR_003.result(Status.SKIPPED, container.target, "Docker did not report the mounts.")
    evidence = []
    for mount in container.mounts:
        source = _clean(mount.source)
        if SOCKET.fullmatch(source) or SOCKET.fullmatch(_clean(mount.destination)):
            evidence.append(f"The Docker socket is mounted at {mount.destination}")
        elif FOLDER_ABOVE_SOCKET.fullmatch(source):
            evidence.append(
                f"The host folder {source}, which can contain the Docker socket, is mounted at "
                f"{mount.destination}"
            )
    if evidence:
        return DKR_003.result(Status.FAIL, container.target, *evidence)
    return DKR_003.result(Status.PASS, container.target, "The Docker socket is not mounted.")


def _clean(path: str) -> str:
    """Simplify a path, so '//run/../run' is seen as '/run'."""
    return "/" + posixpath.normpath(path).lstrip("/") if path else ""


def check_host_network(container: Container) -> Result:
    if container.network_mode is None:
        return DKR_004.result(
            Status.SKIPPED, container.target, "Docker did not report the network mode."
        )
    return DKR_004.result(
        Status.FAIL if container.network_mode == "host" else Status.PASS,
        container.target,
        f"Network mode: {container.network_mode}",
    )


def check_capabilities(container: Container) -> Result:
    if container.added_capabilities is None:
        return DKR_006.result(
            Status.SKIPPED, container.target, "Docker did not report the added capabilities."
        )
    added = {name.upper().removeprefix("CAP_") for name in container.added_capabilities}
    risky = sorted(added & RISKY_CAPABILITIES)
    others = sorted(added - RISKY_CAPABILITIES)
    evidence = []
    if risky:
        evidence.append(f"Risky capabilities added: {', '.join(risky)}")
    if others:
        evidence.append(f"Other capabilities added: {', '.join(others)}")
    return DKR_006.result(
        Status.FAIL if risky else Status.PASS,
        container.target,
        *(evidence or ["No capabilities are added."]),
    )


def check_host_processes(container: Container) -> Result:
    if container.pid_mode is None:
        return DKR_009.result(
            Status.SKIPPED, container.target, "Docker did not report the process list setting."
        )
    if container.pid_mode == "host":
        return DKR_009.result(
            Status.FAIL, container.target, "The container uses the process list of the host."
        )
    return DKR_009.result(
        Status.PASS, container.target, "The container does not see the processes of the host."
    )


def check_security_filters(container: Container) -> Result:
    if container.security_options is None:
        return DKR_010.result(
            Status.SKIPPED, container.target, "Docker did not report the security options."
        )
    # Old versions of Docker also accepted a colon, as in "seccomp:unconfined"
    options = {option.replace(":", "=", 1) for option in container.security_options}
    evidence = [
        f"{name} is switched off."
        for name in ("seccomp", "AppArmor")
        if f"{name.lower()}=unconfined" in options
    ]
    status = Status.FAIL if evidence else Status.PASS
    if "label=disable" in options:
        # Not a failure: Docker adds this itself to privileged and "--pid host" containers
        evidence.append("SELinux separation is off. This matters only on hosts that use SELinux.")
    return DKR_010.result(
        status, container.target, *(evidence or ["seccomp and AppArmor are not switched off."])
    )


def check_host_folders(container: Container) -> Result:
    if container.mounts is None:
        return DKR_011.result(Status.SKIPPED, container.target, "Docker did not report the mounts.")
    evidence = []
    writable = False
    for mount in container.mounts:
        source = _clean(mount.source)
        if SECRET_PATH.fullmatch(source) or (
            not mount.read_only and CONTROL_PATH.fullmatch(source)
        ):
            writable = writable or not mount.read_only
            access = "read-only" if mount.read_only else "writable"
            evidence.append(f"The host path {source} is mounted at {mount.destination} ({access})")
    if evidence:
        severity = Severity.HIGH if writable else Severity.MEDIUM
        return DKR_011.result(Status.FAIL, container.target, *evidence, severity=severity)
    return DKR_011.result(Status.PASS, container.target, "No sensitive host path is mounted.")
