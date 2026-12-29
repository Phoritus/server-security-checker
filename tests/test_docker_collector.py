import json
from collections.abc import Sequence

import pytest

from docker_data import inspect_data
from ssc.collectors.command import CommandError, CommandOutput
from ssc.collectors.docker import (
    DockerError,
    Mount,
    PublishedPort,
    Variable,
    collect_containers,
    parse_container,
)


class FakeDocker:
    """Answers `docker ps` and `docker inspect` for containers given as {project: [id]}."""

    def __init__(self, running: dict[str, list[str]], stopped: dict[str, list[str]] | None = None):
        self.running = running
        self.stopped = stopped or {}
        self.gone: set[str] = set()

    def __call__(self, args: Sequence[str]) -> CommandOutput:
        if args[1] == "ps":
            groups = [self.running, *([self.stopped] if "--all" in args else [])]
            project = args[-1].rpartition("=")[2] if "--filter" in args else None
            ids = [
                i for g in groups for p, found in g.items() if project in (None, p) for i in found
            ]
            return CommandOutput(0, "".join(f"{i}\n" for i in ids), "")
        wanted = args[args.index("container") + 1 :]
        found = [inspect_data(Name=f"/{i}") for i in wanted if i not in self.gone]
        errors = "".join(f"Error response from daemon: No such container: {i}\n" for i in self.gone)
        return CommandOutput(1 if errors else 0, json.dumps(found), errors)


def names(docker: FakeDocker, **options: object) -> list[str]:
    return [c.name for c in collect_containers("docker", run=docker, **options).containers]  # type: ignore[arg-type]


def test_only_running_containers_are_read_by_default() -> None:
    assert names(FakeDocker({"a": ["one"]}, {"a": ["two"]})) == ["one"]


def test_stopped_containers_can_be_included() -> None:
    docker = FakeDocker({"a": ["one"]}, {"a": ["two"]})
    assert names(docker, include_stopped=True) == ["one", "two"]


def test_projects_choose_containers_without_duplicates() -> None:
    docker = FakeDocker({"a": ["one"], "b": ["two"], "c": ["three"]})
    assert names(docker, projects=["a", "b", "a"]) == ["one", "two"]


def test_an_unknown_project_is_an_error_but_the_others_are_read() -> None:
    found = collect_containers("docker", projects=["a", "x"], run=FakeDocker({"a": ["one"]}))
    assert [c.name for c in found.containers] == ["one"]
    assert found.errors == ("No containers belong to the Compose project 'x'.",)


def test_a_stopped_project_suggests_include_stopped() -> None:
    found = collect_containers("docker", projects=["a"], run=FakeDocker({}, {"a": ["one"]}))
    assert "--include-stopped" in found.errors[0]


def test_no_containers_is_a_note_and_not_an_error() -> None:
    found = collect_containers("docker", run=FakeDocker({}))
    assert (found.containers, found.errors) == ((), ())
    assert "--include-stopped" in found.notes[0]


def test_a_container_removed_during_the_scan_is_left_out() -> None:
    docker = FakeDocker({"a": ["one", "two"]})
    docker.gone = {"two"}
    assert names(docker) == ["one"]


@pytest.mark.parametrize(
    "output",
    [
        CommandOutput(1, "", "Cannot connect at unix:///home/me/.docker/docker.sock"),
        CommandOutput(1, "", "permission denied while trying to connect: /home/me/docker.sock"),
        CommandError("docker timed out after 30 seconds"),
    ],
)
def test_docker_errors_are_explained_without_personal_paths(
    output: CommandOutput | CommandError,
) -> None:
    def run(args: Sequence[str]) -> CommandOutput:
        if isinstance(output, CommandError):
            raise output
        return output

    with pytest.raises(DockerError) as stopped:
        collect_containers("docker", run=run)
    assert "/home/me" not in str(stopped.value)


@pytest.mark.parametrize("text", ["not json", '{"a": 1}', '["text"]'])
def test_broken_docker_output_is_an_error(text: str) -> None:
    def run(args: Sequence[str]) -> CommandOutput:
        return CommandOutput(0, "id\n" if args[1] == "ps" else text, "")

    with pytest.raises(DockerError):
        collect_containers("docker", run=run)


def test_a_missing_docker_command_is_an_error() -> None:
    with pytest.raises(DockerError, match="not found"):
        collect_containers(None)


def test_values_of_variables_are_never_kept() -> None:
    data = parse_container(inspect_data(Env=["A_PASSWORD=hunter2=x", "EMPTY=", "BARE"]))
    assert data.environment == {
        "A_PASSWORD": Variable(could_be_secret=True),
        "EMPTY": Variable(could_be_secret=False),
        "BARE": Variable(could_be_secret=False),
    }
    assert "hunter2" not in repr(data)


def test_the_target_shows_the_name_and_state() -> None:
    data = parse_container(inspect_data(Name="/web", Status="created"))
    assert data.target == "web (created)"


def test_mounts_are_read() -> None:
    mounts = [
        {"Type": "bind", "Source": "/a", "Destination": "/b", "RW": False},
        {"Type": "tmpfs", "Source": "", "Destination": "/c"},
    ]
    data = parse_container(inspect_data(Mounts=mounts))
    assert data.mounts == (
        Mount("bind", "/a", "/b", read_only=True),
        Mount("tmpfs", "", "/c", read_only=False),
    )


def test_active_and_configured_ports_are_joined_without_duplicates() -> None:
    data = parse_container(
        inspect_data(
            PortBindings={"80/tcp": [{"HostIp": "", "HostPort": "8080"}]},
            Ports={
                "80/tcp": [
                    {"HostIp": "0.0.0.0", "HostPort": "8080"},
                    {"HostIp": "::", "HostPort": "8080"},
                ],
                "90/tcp": [{"HostIp": "127.0.0.1", "HostPort": "9000"}],
                "91/tcp": None,
            },
        )
    )
    assert data.ports == (
        PublishedPort("", "8080", "80/tcp"),
        PublishedPort("127.0.0.1", "9000", "90/tcp"),
    )


def test_a_random_port_is_shown_by_the_number_docker_picked() -> None:
    data = parse_container(
        inspect_data(
            PortBindings={"80/tcp": [{"HostIp": "", "HostPort": ""}]},
            Ports={"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "49153"}]},
        )
    )
    assert data.ports == (PublishedPort("", "49153", "80/tcp"),)


def test_missing_and_malformed_data_become_none() -> None:
    data = parse_container(
        inspect_data(User=5, Env="text", Privileged="yes", Memory=None, Mounts=[5], CapAdd=[1])
    )
    fields = (data.user, data.environment, data.privileged, data.memory_limit, data.mounts)
    assert fields == (None,) * 5
    assert data.added_capabilities is None
    assert parse_container({}).ports is None


@pytest.mark.parametrize("ports", [{"80/tcp": "text"}, {"80/tcp": ["text"]}, {"80/tcp": 5}])
def test_malformed_ports_become_none(ports: object) -> None:
    assert parse_container(inspect_data(PortBindings=ports)).ports is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("postgres://app:hunter2@db/app", True),
        ("db+postgresql://airflow:airflow@postgres/airflow", True),
        ("redis://:hunter2@redis:6379/0", True),
        ("amqp://a:b@one,amqp://c:d@two", True),
        ("http://couchdb:5984", False),
        ("http://user@host:80/path", False),
        ("http://user:@host", False),
        ("http://host:80/a:b@c", False),
        ("PLAINTEXT://kafka:9092", False),
        ("text", False),
    ],
)
def test_a_password_inside_an_address_is_noticed_but_not_kept(value: str, expected: bool) -> None:
    data = parse_container(inspect_data(Env=[f"SOME_URL={value}"]))
    assert data.environment == {
        "SOME_URL": Variable(could_be_secret=True, has_url_password=expected)
    }
    assert "hunter2" not in repr(data)


def test_many_containers_are_inspected_in_groups() -> None:
    ids = [f"{n:064}" for n in range(544)]
    docker = FakeDocker({"a": ids})
    sizes: list[int] = []

    def run(args: Sequence[str]) -> CommandOutput:
        sizes.append(sum(len(arg) + 1 for arg in args))
        return docker(args)

    found = collect_containers("docker", run=run).containers
    assert [c.name for c in found] == ids
    assert max(sizes) < 32_000  # The limit for one command on Windows


@pytest.mark.parametrize(
    ("value", "expected"),
    [("yes", False), ("True", False), ("off", False), ("1", True), ("yes!", True), ("", False)],
)
def test_an_on_off_switch_cannot_be_a_secret(value: str, expected: bool) -> None:
    data = parse_container(inspect_data(Env=[f"ALLOW_EMPTY_PASSWORD={value}"]))
    assert data.environment == {"ALLOW_EMPTY_PASSWORD": Variable(could_be_secret=expected)}
