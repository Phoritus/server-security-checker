"""Builds the part of `docker inspect` output that ssc reads. All values are fake."""

from typing import Any

from ssc.collectors.docker import Container, parse_container


def inspect_data(**changes: Any) -> dict[str, Any]:
    """A safe, running container. `changes` replaces keys by name, wherever they are."""
    data: dict[str, Any] = {
        "Name": "/app",
        "State": {"Status": "running"},
        "Config": {"User": "1000", "Env": ["PATH=/bin"]},
        "HostConfig": {
            "Privileged": False,
            "NetworkMode": "bridge",
            "PidMode": "",
            "SecurityOpt": None,
            "PortBindings": {},
            "CapAdd": None,
            "Memory": 64_000_000,
        },
        "NetworkSettings": {"Ports": {}},
        "Mounts": [],
    }
    for key, value in changes.items():
        home = next(
            (part for part in data.values() if isinstance(part, dict) and key in part), data
        )
        home[key] = value
    return data


def container(**changes: Any) -> Container:
    return parse_container(inspect_data(**changes))


def empty_container() -> Container:
    """A container that Docker reported nothing about."""
    return parse_container({})
