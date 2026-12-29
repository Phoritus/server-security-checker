"""Checks on what a container exposes, and on what it can use up."""

from ssc.checks.base import CheckInfo
from ssc.collectors.docker import Container, PublishedPort, Variable
from ssc.models import Result, Severity, Status

DKR_005 = CheckInfo(
    id="DKR-005",
    title="Port is published on all interfaces",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "Anyone on a network that the host is connected to can reach the port. Docker's own "
        "firewall rules can let traffic in even when a host firewall such as ufw blocks it."
    ),
    how_to_fix=(
        "If only the host uses the port, publish it as '127.0.0.1:8080:80'. If only other "
        "containers use it, do not publish it."
    ),
    reference="https://docs.docker.com/engine/network/port-publishing/",
)

DKR_007 = CheckInfo(
    id="DKR-007",
    title="Environment variables seem to hold a plain-text secret",
    severity=Severity.MEDIUM,
    why_it_matters=(
        "Anyone who can inspect the container can read its variables, and programs often write "
        "them to logs."
    ),
    how_to_fix=(
        "Put the secret in a file with Docker or Compose secrets, and give the program the path. "
        "Many images support this with a variable that ends in _FILE. Then change the secret."
    ),
    reference="https://docs.docker.com/compose/how-tos/use-secrets/",
)

DKR_008 = CheckInfo(
    id="DKR-008",
    title="No memory limit is set",
    severity=Severity.LOW,
    why_it_matters=(
        "One broken or attacked container can use all the memory, and stop everything else on "
        "the host."
    ),
    how_to_fix="Set a limit with '--memory' or 'mem_limit:', based on what the program needs.",
    reference="https://docs.docker.com/engine/containers/resource_constraints/",
)

SECRET_WORDS = (
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "ENCRYPTION_KEY",
    "PRESHARED_KEY",
    "APP_KEY",
    "CREDENTIAL",
)


def check_published_ports(container: Container) -> Result:
    if container.ports is None:
        return DKR_005.result(Status.SKIPPED, container.target, "Docker did not report the ports.")
    exposed = [_describe(port) for port in container.ports if not port.host_address]
    others = [_describe(port) for port in container.ports if port.host_address]
    evidence = []
    if exposed:
        evidence.append(f"Published on all interfaces: {', '.join(exposed)}")
    if others:
        evidence.append(f"Published on one address, not counted as a failure: {', '.join(others)}")
    return DKR_005.result(
        Status.FAIL if exposed else Status.PASS,
        container.target,
        *(evidence or ["No ports are published."]),
    )


def _describe(port: PublishedPort) -> str:
    host = port.host_port or "any free port"
    if port.host_address:
        host = f"{port.host_address} port {host}"
    return f"{host} to container port {port.container_port}"


def check_secret_variables(container: Container) -> Result:
    if container.environment is None:
        return DKR_007.result(
            Status.SKIPPED, container.target, "Docker did not report the environment variables."
        )
    names = sorted(
        name for name, variable in container.environment.items() if _is_secret(name, variable)
    )
    if names:
        return DKR_007.result(
            Status.FAIL,
            container.target,
            f"Variables with a value, which is not shown here: {', '.join(names)}",
        )
    return DKR_007.result(
        Status.PASS, container.target, "No variable seems to hold a plain-text secret."
    )


def _is_secret(name: str, variable: Variable) -> bool:
    if not variable.could_be_secret:
        return False
    if variable.has_url_password:
        return True
    name = name.upper()
    if name.endswith("_FILE"):  # Holds the path of a secret, not the secret
        return False
    # These must be whole words: MAX_TOKENS is a number, and BYPASS is not a password.
    # PASS and PWD also need another word: PWD alone is the current folder.
    words = name.split("_")
    if "TOKEN" in words or (len(words) > 1 and not {"PASS", "PWD", "PW"}.isdisjoint(words)):
        return True
    return any(word in name for word in SECRET_WORDS)


def check_memory_limit(container: Container) -> Result:
    if container.memory_limit is None:
        return DKR_008.result(
            Status.SKIPPED, container.target, "Docker did not report the memory limit."
        )
    if container.memory_limit == 0:
        return DKR_008.result(Status.FAIL, container.target, "The container has no memory limit.")
    return DKR_008.result(
        Status.PASS, container.target, f"Memory limit: {container.memory_limit} bytes"
    )
