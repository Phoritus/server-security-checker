"""The ssc command."""

import os
import shlex
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import typer

from ssc.collectors.network import Port
from ssc.models import ExitCode, Severity
from ssc.reporters.json_report import render_json
from ssc.reporters.summary import render_summary
from ssc.scan import HOST_CHECKS, scan_host

# Plain help text: styled help prints straight to standard output, which is kept for the report.
app = typer.Typer(add_completion=False, rich_markup_mode=None)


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
    allow_port: Annotated[
        list[str] | None,
        typer.Option(
            metavar="PORT/PROTOCOL",
            help="With --host: accept this exposed port, for example 22/tcp. Can be repeated.",
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option(help="Write the report to this file instead of the terminal.")
    ] = None,
    fail_on: Annotated[
        Severity,
        typer.Option(case_sensitive=False, help="Lowest severity that makes the exit code 1."),
    ] = Severity.LOW,
) -> None:
    """Run the checks and write a JSON report."""
    if not host:
        typer.echo(ctx.get_help(), err=True)
        raise typer.Exit(ExitCode.ERROR)
    allowed_ports = _read_ports(allow_port or [])
    if sys.platform != "linux":
        raise _fail("--host only works on Linux. Use WSL, a virtual machine or the lab.")

    result = scan_host(allowed_ports)
    report = render_json(result)
    if output is None:
        typer.echo(report)
    else:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            raise _fail(f"could not write {output} ({error.strerror})") from error

    typer.echo(render_summary(result), err=True)
    if result.skipped and not is_root():
        typer.echo("Some skipped checks may need root. To try again with root:", err=True)
        typer.echo(f"  {rerun_with_sudo(sys.argv)}", err=True)
    raise typer.Exit(result.exit_code(fail_on))


@app.command()
def list_checks() -> None:
    """Show every check and its severity."""
    for check in HOST_CHECKS:
        typer.echo(f"{check.info.id}  {check.info.severity:<8}  {check.info.title}")


def main() -> None:
    try:
        app()
    except Exception as error:
        # Name only the error type: its message could contain scanned data.
        typer.echo(f"ssc: internal error ({type(error).__name__})", err=True)
        sys.exit(ExitCode.ERROR)
