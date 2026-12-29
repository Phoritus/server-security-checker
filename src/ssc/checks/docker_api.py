"""The check on the network access of the Docker daemon."""

import ipaddress

from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.docker_api import DockerApi
from ssc.collectors.network import Listeners
from ssc.models import Result, Severity, Status

LNX_009 = CheckInfo(
    id="LNX-009",
    title="Docker API accepts anyone from the network",
    severity=Severity.CRITICAL,
    why_it_matters=(
        "Whoever can use the Docker API can start a container with full access to this system. "
        "Attackers search the internet for open Docker ports and take over servers this way."
    ),
    how_to_fix=(
        "Remove the 'tcp://' address from the '-H' option of dockerd or from 'hosts' in "
        "/etc/docker/daemon.json, then restart Docker. To manage Docker from another computer, "
        "use 'docker context' with SSH, or require certificates with '--tlsverify'."
    ),
    reference="https://docs.docker.com/engine/security/protect-access/",
)


def check_docker_api(api: DockerApi, listeners: Listeners | Unavailable) -> Result:
    ports = ", ".join(str(port) for port in sorted(api.unprotected_ports))
    unknown = list(api.incomplete)
    if ports:
        if isinstance(listeners, Unavailable):
            unknown.append(listeners.reason.removesuffix("."))
        else:
            unknown += listeners.incomplete
            reachable = {
                item.port
                for item in listeners.items
                if item.port in api.unprotected_ports
                and not ipaddress.ip_address(item.address).is_loopback
            }
            if reachable:
                shown = ", ".join(str(port) for port in sorted(reachable))
                return LNX_009.result(
                    Status.FAIL,
                    "host",
                    f"The Docker API can be reached on {shown} and does not ask who is calling.",
                )
    if unknown:
        evidence = [f"The search was incomplete: {'; '.join(unknown)}."]
        if ports:
            evidence.append(f"Docker is set to offer its API without protection on {ports}.")
        return LNX_009.result(Status.SKIPPED, "host", *evidence)
    if ports:
        return LNX_009.result(
            Status.PASS,
            "host",
            f"The Docker API on {ports} cannot be reached from the network, but every user of "
            "this system can use it.",
        )
    return LNX_009.result(
        Status.PASS, "host", "No Docker daemon offers its API without protection."
    )
