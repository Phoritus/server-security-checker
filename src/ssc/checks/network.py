"""Checks on the network services of the system."""

import ipaddress
from collections.abc import Iterable

from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.network import Listeners, Port
from ssc.models import Result, Severity, Status

LNX_007 = CheckInfo(
    id="LNX-007",
    title="Services listen on all network interfaces",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "A service that listens on all interfaces can be reached from every network the system "
        "is connected to. Each one is another way in for an attacker."
    ),
    how_to_fix=(
        "Run 'sudo ss -tulpn' to see which program uses each port. Stop it if it is not needed, "
        "or set it to listen on 127.0.0.1 if only this system uses it. If a port is open on "
        "purpose, protect it with a firewall and accept it with '--allow-port'."
    ),
    reference="https://man7.org/linux/man-pages/man8/ss.8.html",
)


def check_exposed_services(
    listeners: Listeners | Unavailable, allowed_ports: frozenset[Port]
) -> Result:
    if isinstance(listeners, Unavailable):
        return LNX_007.result(Status.SKIPPED, "host", listeners.reason)

    everywhere: set[Port] = set()
    specific: list[str] = []
    for item in listeners.items:
        address = ipaddress.ip_address(item.address)
        if address.is_unspecified:
            everywhere.add(item.port)
        elif not address.is_loopback:
            specific.append(f"{item.port} on {address}")

    exposed = everywhere - allowed_ports
    evidence = []
    if exposed:
        evidence.append(f"Listening on all interfaces: {_join(sorted(exposed))}")
    if allowed := everywhere & allowed_ports:
        evidence.append(f"Listening on all interfaces, allowed: {_join(sorted(allowed))}")
    if specific:
        evidence.append(f"Listening on one address, not counted as a failure: {_join(specific)}")
    if listeners.incomplete:
        evidence.append(f"The search was incomplete: {'; '.join(listeners.incomplete)}.")

    if exposed:
        return LNX_007.result(Status.FAIL, "host", *evidence)
    if listeners.incomplete:
        return LNX_007.result(Status.SKIPPED, "host", *evidence)
    return LNX_007.result(
        Status.PASS, "host", *(evidence or ["No service can be reached from the network."])
    )


def _join(items: Iterable[object]) -> str:
    return ", ".join(str(item) for item in items)
