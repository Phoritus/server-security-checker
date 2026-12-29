"""The ssc command."""

import os
import shlex
import shutil
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from ssc.collectors.network import Port
from ssc.models import ExitCode, ScanResult, Severity
from ssc.reporters.document import render_html, render_markdown
from ssc.reporters.json_report import render_json
from ssc.reporters.summary import render_summary
from ssc.scan import DOCKER_CHECKS, HOST_CHECKS, combine, scan_docker, scan_host

# Plain help text: styled help prints straight to standard output, which is kept for the report.
app = typer.Typer(add_completion=False, rich_markup_mode=None)


class Format(StrEnum):
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


def _render(scan: ScanResult, report_format: Format) -> str:
    match report_format:
        case Format.JSON:
            return render_json(scan)
        case Format.MARKDOWN:
            return render_markdown(scan, datetime.now(UTC))
        case Format.HTML:
            return render_html(scan, datetime.now(UTC))


@app.callback()
def root() -> None:
    """Read-only security checks for a Linux system and its Docker containers."""


def is_root() -> bool:
    return os.geteuid() == 0


def rerun_with_sudo(argv: Sequence[str]) -> str:
    """Build a sudo command with the full path to ssc.

    uv installs ssc in the user's own folder, which sudo does not search.
    """
    program = Path(shutil.which(argv[0]) or argv[0]).absolute()
    return shlex.join(["sudo", str(program), *argv[1:]])


def _fail(message: str) -> typer.Exit:
    typer.echo(f"ssc: {message}", err=True)
    return typer.Exit(ExitCode.ERROR)


def _read_ports(values: list[str]) -> frozenset[Port]:
    try:
        return frozenset(Port.parse(value) for value in values)
    except ValueError as error:
        raise _fail(str(error)) from error


@app.command()
def scan(
    ctx: typer.Context,
    host: Annotated[bool, typer.Option("--host", help="Check this Linux system.")] = False,
    docker: Annotated[
        bool, typer.Option("--docker", help="Check the running containers of the local Docker.")
    ] = False,
    include_stopped: Annotated[
        bool,
        typer.Option(
            "--include-stopped", help="With --docker: also check containers that are not running."
        ),
    ] = False,
    project: Annotated[
        list[str] | None,
        typer.Option(
            metavar="NAME",
            help="With --docker: check only this Compose project. Can be repeated.",
        ),
    ] = None,
    allow_port: Annotated[
        list[str] | None,
        typer.Option(
            metavar="PORT/PROTOCOL",
            help="With --host: accept this exposed port, for example 22/tcp. Can be repeated.",
        ),
    ] = None,
    report_format: Annotated[
        Format, typer.Option("--format", help="The kind of report to write.")
    ] = Format.JSON,
    output: Annotated[
        Path | None, typer.Option(help="Write the report to this file instead of the terminal.")
    ] = None,
    fail_on: Annotated[
        Severity,
        typer.Option(case_sensitive=False, help="Lowest severity that makes the exit code 1."),
    ] = Severity.LOW,
) -> None:
    """Run the checks and write a report."""
    if not host and not docker:
        typer.echo(ctx.get_help(), err=True)
        raise typer.Exit(ExitCode.ERROR)
    if allow_port and not host:
        raise _fail("This option needs --host: --allow-port.")
    if (include_stopped or project) and not docker:
        raise _fail("This option needs --docker: --include-stopped or --project.")
    allowed_ports = _read_ports(allow_port or [])
    if host and sys.platform != "linux":
        raise _fail("--host only works on Linux. Use WSL, a virtual machine or the lab.")

    scans = []
    if host:
        scans.append(scan_host(allowed_ports))
    if docker:
        scans.append(scan_docker(include_stopped, project or []))
    result = combine(scans)
    report = _render(result, report_format)
    if output is None:
        typer.echo(report)
    else:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            raise _fail(f"could not write {output} ({error.strerror})") from error

    typer.echo(render_summary(result), err=True)
    if any(r.target == "host" for r in result.skipped) and not is_root():
        typer.echo("Some skipped checks may need root. To try again with root:", err=True)
        typer.echo(f"  {rerun_with_sudo(sys.argv)}", err=True)
    raise typer.Exit(result.exit_code(fail_on))


@app.command()
def list_checks() -> None:
    """Show every check and its severity."""
    for info in [*(c.info for c in HOST_CHECKS), *(c.info for c in DOCKER_CHECKS)]:
        typer.echo(f"{info.id}  {info.severity:<8}  {info.title}")


def main() -> None:
    try:
        app()
    except Exception as error:
        # Name only the error type: its message could contain scanned data.
        typer.echo(f"ssc: internal error ({type(error).__name__})", err=True)
        sys.exit(ExitCode.ERROR)
