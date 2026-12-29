import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ssc import cli
from ssc.checks.base import CheckInfo
from ssc.collectors.network import Port
from ssc.models import ScanResult, Severity, Status

INFO = CheckInfo("TST-001", "Root login", Severity.MEDIUM, "why", "fix", "ref")
SKIPPED = INFO.result(Status.SKIPPED, "host", "sshd needs root")
SCAN = ScanResult(results=(INFO.result(Status.FAIL, "host", "seen"), SKIPPED))
CLEAN = ScanResult(results=(INFO.result(Status.PASS, "host", "fine"),))

runner = CliRunner()


def use_scan(monkeypatch: pytest.MonkeyPatch, scan: ScanResult, root: bool = True) -> None:
    monkeypatch.setattr(cli, "scan_host", lambda allowed_ports: scan)
    monkeypatch.setattr(cli, "is_root", lambda: root)


def test_list_checks_shows_id_severity_and_title() -> None:
    result = runner.invoke(cli.app, ["list-checks"])
    assert result.exit_code == 0
    assert "LNX-001" in result.stdout
    assert "HIGH" in result.stdout
    assert "SSH allows direct root login" in result.stdout


def test_scan_without_a_target_shows_help_and_exits_2() -> None:
    result = runner.invoke(cli.app, ["scan"])
    assert result.exit_code == 2
    assert "--host" in result.stderr
    assert result.stdout == ""


def test_json_goes_to_standard_output_and_the_summary_does_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_scan(monkeypatch, SCAN)
    result = runner.invoke(cli.app, ["scan", "--host"])
    report = json.loads(result.stdout)
    assert report["summary"] == {"findings": 1, "passed": 0, "skipped": 1}
    assert [r["status"] for r in report["results"]] == ["FAIL", "SKIPPED"]
    assert "1 finding, 0 passed, 1 skipped" in result.stderr


def test_the_summary_gives_each_skip_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan(monkeypatch, SCAN)
    result = runner.invoke(cli.app, ["scan", "--host"])
    assert "sshd needs root" in result.stderr


def test_the_summary_cannot_send_control_codes_to_the_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_scan(monkeypatch, ScanResult(results=(INFO.result(Status.SKIPPED, "host", "\x1b[2Jx"),)))
    assert "\x1b" not in runner.invoke(cli.app, ["scan", "--host"]).stderr


def test_output_option_writes_the_report_to_a_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    use_scan(monkeypatch, SCAN)
    path = tmp_path / "report.json"
    result = runner.invoke(cli.app, ["scan", "--host", "--output", str(path)])
    assert result.stdout == ""
    assert json.loads(path.read_text())["summary"]["findings"] == 1


def test_an_unwritable_output_path_exits_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    use_scan(monkeypatch, SCAN)
    result = runner.invoke(cli.app, ["scan", "--host", "--output", str(tmp_path / "no/x.json")])
    assert result.exit_code == 2
    assert "could not write" in result.stderr


@pytest.mark.parametrize(
    ("scan", "options", "expected"),
    [(SCAN, [], 1), (SCAN, ["--fail-on", "high"], 0), (CLEAN, [], 0)],
)
def test_exit_codes(
    monkeypatch: pytest.MonkeyPatch, scan: ScanResult, options: list[str], expected: int
) -> None:
    use_scan(monkeypatch, scan)
    assert runner.invoke(cli.app, ["scan", "--host", *options]).exit_code == expected


def test_a_skip_without_root_suggests_sudo_only_in_the_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_scan(monkeypatch, SCAN, root=False)
    result = runner.invoke(cli.app, ["scan", "--host"])
    assert "sudo /" in result.stderr
    assert "sudo /" not in result.stdout


def test_no_sudo_suggestion_when_already_root(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan(monkeypatch, SCAN)
    assert "sudo /" not in runner.invoke(cli.app, ["scan", "--host"]).stderr


def test_the_sudo_command_uses_the_full_path_and_quotes_arguments() -> None:
    command = cli.rerun_with_sudo(["/home/me/.local/bin/ssc", "scan", "--output", "my report"])
    assert command == "sudo /home/me/.local/bin/ssc scan --output 'my report'"


def test_scanning_a_host_that_is_not_linux_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan(monkeypatch, CLEAN)
    monkeypatch.setattr("sys.platform", "darwin")
    result = runner.invoke(cli.app, ["scan", "--host"])
    assert result.exit_code == 2
    assert "Linux" in result.stderr


def test_an_unexpected_crash_exits_2_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def crash(allowed_ports: frozenset[Port]) -> ScanResult:
        raise RuntimeError("private detail")

    monkeypatch.setattr(cli, "scan_host", crash, raising=False)
    monkeypatch.setattr("sys.argv", ["ssc", "scan", "--host"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    assert "private detail" not in capsys.readouterr().err


def test_allowed_ports_reach_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[frozenset[Port]] = []

    def fake_scan(allowed_ports: frozenset[Port]) -> ScanResult:
        seen.append(allowed_ports)
        return CLEAN

    monkeypatch.setattr(cli, "scan_host", fake_scan)
    options = ["--allow-port", "22/tcp", "--allow-port", "53/udp"]
    assert runner.invoke(cli.app, ["scan", "--host", *options]).exit_code == 0
    assert seen == [frozenset({Port(22, "tcp"), Port(53, "udp")})]


def test_a_bad_allowed_port_exits_2() -> None:
    result = runner.invoke(cli.app, ["scan", "--host", "--allow-port", "ssh"])
    assert result.exit_code == 2
    assert "22/tcp" in result.stderr


FAILED_CONTAINER = ScanResult(results=(INFO.result(Status.FAIL, "app (running)", "seen"),))


def use_docker(monkeypatch: pytest.MonkeyPatch, scan: ScanResult) -> list[tuple[bool, list[str]]]:
    calls: list[tuple[bool, list[str]]] = []

    def fake(include_stopped: bool, projects: list[str]) -> ScanResult:
        calls.append((include_stopped, projects))
        return scan

    monkeypatch.setattr(cli, "scan_docker", fake)
    return calls


def test_docker_options_reach_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = use_docker(monkeypatch, FAILED_CONTAINER)
    options = ["--include-stopped", "--project", "a", "--project", "b"]
    assert runner.invoke(cli.app, ["scan", "--docker", *options]).exit_code == 1
    assert calls == [(True, ["a", "b"])]


def test_both_scans_are_put_in_one_report(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan(monkeypatch, CLEAN)
    use_docker(monkeypatch, FAILED_CONTAINER)
    report = json.loads(runner.invoke(cli.app, ["scan", "--host", "--docker"]).stdout)
    assert [r["target"] for r in report["results"]] == ["host", "app (running)"]


def test_host_results_are_kept_when_docker_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan(monkeypatch, CLEAN)
    use_docker(monkeypatch, ScanResult(results=(), errors=("Docker could not be reached.",)))
    result = runner.invoke(cli.app, ["scan", "--host", "--docker"])
    assert result.exit_code == 2
    assert len(json.loads(result.stdout)["results"]) == 1
    assert "Docker could not be reached." in result.stderr


def test_a_docker_scan_works_on_a_system_that_is_not_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    use_docker(monkeypatch, FAILED_CONTAINER)
    monkeypatch.setattr("sys.platform", "darwin")
    assert runner.invoke(cli.app, ["scan", "--docker"]).exit_code == 1


def test_notes_are_shown_in_the_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    use_docker(monkeypatch, ScanResult(results=(), notes=("No containers were found.",)))
    assert "No containers were found." in runner.invoke(cli.app, ["scan", "--docker"]).stderr


def test_a_skipped_container_check_does_not_suggest_sudo(monkeypatch: pytest.MonkeyPatch) -> None:
    skipped = INFO.result(Status.SKIPPED, "app (running)", "unknown")
    use_docker(monkeypatch, ScanResult(results=(skipped,)))
    monkeypatch.setattr(cli, "is_root", lambda: False)
    assert "sudo" not in runner.invoke(cli.app, ["scan", "--docker"]).stderr


@pytest.mark.parametrize(
    "options",
    [
        ["--docker", "--allow-port", "22/tcp"],
        ["--host", "--include-stopped"],
        ["--host", "--project", "a"],
    ],
)
def test_an_option_for_the_other_scan_exits_2(options: list[str]) -> None:
    result = runner.invoke(cli.app, ["scan", *options])
    assert result.exit_code == 2
    assert "needs --" in result.stderr


def test_list_checks_includes_the_docker_checks() -> None:
    assert "DKR-001" in runner.invoke(cli.app, ["list-checks"]).stdout


@pytest.mark.parametrize(("name", "start"), [("markdown", "# "), ("html", "<!doctype html>")])
def test_the_format_option_chooses_the_report(
    monkeypatch: pytest.MonkeyPatch, name: str, start: str
) -> None:
    use_scan(monkeypatch, SCAN)
    result = runner.invoke(cli.app, ["scan", "--host", "--format", name])
    assert result.exit_code == 1
    assert result.stdout.startswith(start)
