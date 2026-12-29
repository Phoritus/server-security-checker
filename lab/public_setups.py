"""Scan the services of public Docker setup files and check every answer.

For each collection this script downloads the files, creates every service as a container that
never starts, scans all of them at once, and compares the answers of ssc with answers worked out
straight from the files. The rules in expected_failures() are written again on purpose and share
no code with ssc, so a mistake in ssc shows up as a difference.

The real image is always replaced by a harmless one, so its own default user is not tested.
Mounts of relative folders are left out.

    uv run lab/public_setups.py          Run everything and clean up
    uv run lab/public_setups.py keep     The same, but leave the containers in place
    uv run lab/public_setups.py clean    Only remove the containers
"""

import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# The version of each collection, and how many services it must have. A different number means
# that a file could not be read, or that two services got the same name.
COLLECTIONS = {
    "vulhub/vulhub": ("d984c609ade70c73655ed837f8718fc33c4a1fff", 463),
    "docker/awesome-compose": ("2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959", 81),
    "Haxxnet/Compose-Examples": ("73a65a318a1cb02a3aa4bfc3ecc33006604192d7", 290),
}
FOLDER = Path(__file__).parent.parent / "reports" / "public-setups"
PROJECT = "ssc-public"
SETTINGS = [
    "privileged",
    "ports",
    "environment",
    "cap_add",
    "security_opt",
    "user",
    "mem_limit",
    "network_mode",
    "pid",
]
SERVICES_PER_PROJECT = 110

# Hundreds of containers at the same time can overload Docker
COMPOSE = ("docker", "compose", "--parallel", "4")

Service = dict[str, Any]


def run(*args: str, folder: Path | None = None, text: str = "") -> subprocess.CompletedProcess[str]:
    # Give the files no variables of this computer, except those that Docker needs
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME") or k.startswith("DOCKER_")}
    return subprocess.run(  # noqa: S603 - a list of arguments, without a shell
        args, cwd=folder, input=text, env=env, capture_output=True, text=True, timeout=300
    )


def download(name: str, commit: str) -> list[Path]:
    folder = FOLDER / name.replace("/", "-")
    if run("git", "-C", str(folder), "rev-parse", "HEAD").stdout.strip() != commit:
        shutil.rmtree(folder, ignore_errors=True)  # A download that did not finish
        folder.mkdir(parents=True)
        for command in (
            ["init", "--quiet"],
            ["fetch", "--quiet", "--depth=1", f"https://github.com/{name}", commit],
            ["checkout", "--quiet", "FETCH_HEAD"],
        ):
            run("git", *command, folder=folder).check_returncode()
    pattern = re.compile(r"(docker-)?compose.*\.ya?ml")
    return sorted(path for path in folder.rglob("*") if pattern.fullmatch(path.name))


def read_services(path: Path) -> dict[str, Service] | None:
    """Let Docker Compose read one file, and keep only the settings that ssc looks at."""
    command = ("docker", "compose", "-p", "x", "-f", path.name, "config")
    done = run(*command, "--format=json", "--no-path-resolution", folder=path.parent)
    if done.returncode:
        return None
    services = {}
    for name, source in json.loads(done.stdout)["services"].items():
        service: Service = {key: source[key] for key in SETTINGS if source.get(key)}
        for key in ("network_mode", "pid"):  # These name another service that is not there
            if str(service.get(key, "")).startswith(("service:", "container:")):
                del service[key]
        limits = source.get("deploy", {}).get("resources", {}).get("limits", {})
        if "memory" in limits:
            service["mem_limit"] = limits["memory"]
        service["volumes"] = [
            {key: mount[key] for key in ("type", "source", "target", "read_only") if key in mount}
            for mount in source.get("volumes", [])
            if mount["type"] == "bind" and mount["source"].startswith("/")
        ]
        words = f"{PROJECT}-{path.parent.relative_to(FOLDER)}-{path.stem}-{name}".lower()
        container = re.sub(r"[^a-z0-9]+", "-", words).strip("-")
        service |= {"image": "busybox:1.37", "command": ["true"], "restart": "no"}
        services[container] = service | {"container_name": container}
    return services


def has_password(address: str) -> bool:
    try:
        return any(urlsplit(part).password for part in re.split(r"[,\s]+", address))
    except ValueError:
        return False


def names_a_secret(name: str) -> bool:
    name = name.upper()
    if name.endswith("_FILE"):
        return False
    long_words = "PASSWORD PASSWD SECRET API_KEY APIKEY ACCESS_KEY PRIVATE_KEY ENCRYPTION_KEY"
    long_words += " PRESHARED_KEY APP_KEY"
    if any(word in name for word in [*long_words.split(), "CREDENTIAL"]):
        return True
    return bool(re.search(r"(^|_)TOKEN(_|$)|_(PASS|PWD|PW)(_|$)|^(PASS|PWD|PW)_", name))


def expected_failures(service: Service) -> set[str]:
    mounts = [
        (mount["source"].rstrip("/") or "/", not mount.get("read_only", False))
        for mount in service["volumes"]
    ]
    variables = service.get("environment", {}).items()
    risky = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH"}
    private_paths = "/ /etc /root /home /proc /var /var/lib /var/lib/docker /etc/shadow /etc/ssh"
    docker_logs = "/var/lib/docker/containers"
    control_paths = "/boot /dev /sys /usr /bin /sbin /lib /lib64 /lib/modules /sys/fs/cgroup"
    answers = {
        "DKR-001": str(service.get("user", "")).split(":")[0] in ("", "0", "root"),
        "DKR-002": bool(service.get("privileged")),
        "DKR-003": any(
            path in ("/", "/run", "/var/run", "/var") or path.endswith("/docker.sock")
            for path, _ in mounts
        ),
        "DKR-004": service.get("network_mode") == "host",
        "DKR-005": any(
            port.get("host_ip", "") in ("", "0.0.0.0", "::")  # noqa: S104 - compared, not opened
            for port in service.get("ports", [])
        ),
        "DKR-006": bool(
            {name.removeprefix("CAP_") for name in service.get("cap_add", [])}
            & (risky | {"NET_ADMIN", "BPF"})
        ),
        "DKR-007": any(
            str(value or "").lower() not in ("", "yes", "no", "true", "false", "on", "off")
            and (names_a_secret(name) or has_password(str(value)))
            for name, value in variables
        ),
        "DKR-008": not service.get("mem_limit"),
        "DKR-009": service.get("pid") == "host",
        "DKR-010": any("unconfined" in option for option in service.get("security_opt", [])),
        "DKR-011": any(
            path in [*private_paths.split(), docker_logs]
            or re.match(r"/home/[^/]+$|(/root|/home/[^/]+)/\.(ssh|aws|kube|docker)\b", path)
            or (writable and path in control_paths.split())
            for path, writable in mounts
        ),
    }
    return {check for check, fails in answers.items() if fails}


def create(services: dict[str, Service]) -> list[str]:
    """Create the containers, but never start them. Returns the project names."""
    names = sorted(services)
    projects = []
    for start in range(0, len(names), SERVICES_PER_PROJECT):
        project = f"{PROJECT}-{start // SERVICES_PER_PROJECT}"
        part = {name: services[name] for name in names[start : start + SERVICES_PER_PROJECT]}
        command = (*COMPOSE, "-p", project, "-f", "-", "create")
        done = run(*command, text=json.dumps({"services": part}).replace("$", "$$"))
        if done.returncode:
            sys.exit(f"Docker could not create the containers: {done.stderr[-500:]}")
        projects.append(project)
    return projects


def clean() -> None:
    found = run("docker", "compose", "ls", "--all", "--quiet", "--filter", f"name={PROJECT}-")
    for project in found.stdout.split():
        if re.fullmatch(rf"{PROJECT}-\d+", project):
            run(*COMPOSE, "-p", project, "down").check_returncode()


def scan(projects: list[str]) -> dict[tuple[str, str], str]:
    options = [option for project in projects for option in ("--project", project)]
    command = [sys.executable, "-c", "from ssc.cli import main; main()", "scan", "--docker"]
    done = run(*command, "--include-stopped", *options)
    report = json.loads(done.stdout)
    if report["errors"]:
        sys.exit(f"The scan had an error: {report['errors']}")
    return {(r["target"].split(" ")[0], r["id"]): r["status"] for r in report["results"]}


def main(mode: str = "") -> int:
    clean()
    if mode == "clean":
        return 0
    collections: dict[str, dict[str, Service]] = {}
    for name, (commit, expected) in COLLECTIONS.items():
        files = download(name, commit)
        with ThreadPoolExecutor(6) as pool:
            answers = list(pool.map(read_services, files))
        collections[name] = {k: v for found in answers if found for k, v in found.items()}
        unread = sum(found is None for found in answers)
        count = len(collections[name])
        print(f"{name}: {len(files)} files, {unread} unreadable, {count} services", flush=True)
        if count != expected:
            sys.exit(f"Expected {expected} services in {name}. Was a file not read?")

    everything = {k: v for services in collections.values() for k, v in services.items()}
    try:
        statuses = scan(create(everything))
    finally:
        if mode != "keep":
            clean()

    different = compared = 0
    for name, services in collections.items():
        findings: Counter[str] = Counter()
        for container, service in services.items():
            failures = expected_failures(service)
            for check in (f"DKR-{number:03}" for number in range(1, 12)):
                want = "FAIL" if check in failures else "PASS"
                got = statuses.get((container, check), "no result")
                findings[check] += got == "FAIL"
                compared += 1
                if want != got:
                    different += 1
                    print(f"  DIFFERENT {container} {check}: expected {want}, got {got}")
        print(name, " ".join(f"{check}={findings[check]}" for check in sorted(findings)))
    print(f"{len(everything)} containers, {compared} answers compared, {different} different")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
