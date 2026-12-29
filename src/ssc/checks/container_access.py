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
