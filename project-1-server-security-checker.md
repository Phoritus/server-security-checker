# Project 1: Server Security Checker

You are helping me build this project in Claude Code. This file is the full brief. Follow it for the whole project.

## 1. Current state

- Nothing is built. Start from an empty repository.
- Working name: `server-security-checker`. The command is `ssc`.
- Me: Computer Science student. Comfortable with Python, FastAPI, Docker, GitHub Actions and SonarQube. New to Linux hardening and networking, so explain those as we go.
- Purpose: a portfolio project for a Security Intern application. The role reviews the security setup of Linux and Docker servers, checks client systems, and writes security documents.

## 2. Goal

Build a read-only Python command-line tool that checks a Linux system and its Docker containers for risky settings, then writes a report saying what is wrong, why it matters and how to fix it.

One-sentence pitch: "Run one command and get a prioritised, plain-English security report for a Linux and Docker server."

### Success looks like

1. `ssc scan` finds every planted problem in the vulnerable lab.
2. The same scan on the hardened lab reports none of those problems.
3. Anyone with Docker can reproduce both results from the README.
4. I can explain every check in an interview without notes.

### Not in scope

- Changing or fixing the scanned system automatically
- Exploiting anything, password guessing, or scanning other people's networks
- A web dashboard, user accounts, or a hosted service
- Full CIS Benchmark coverage. Never claim CIS compliance.

## 3. Rules

1. **Read-only.** No check may change the target.
2. **Authorised targets only.** Use the local lab or a machine I own. Never add a feature that sweeps address ranges.
3. **No secrets in output.** If a check finds a likely secret, report its location and variable name, never its value.
4. **No invented results.** Every number, finding and screenshot in the docs must come from a real run.
5. **Unknown is not a pass.** If a check lacks permission or data, return `SKIPPED` with the reason.
6. **Safe commands.** Call subprocesses with argument lists and timeouts. Never use `shell=True`.
7. **Lab isolation.** Bind lab ports to `127.0.0.1` only. Use fake credentials, clearly labelled.
8. **Do not mount the Docker socket** into a container without asking me first and explaining the risk.

## 4. Technical design

| Area | Choice |
|---|---|
| Language | Python 3.12+, type hints throughout |
| CLI | Typer |
| Data models | Pydantic |
| Reports | JSON, plus Markdown or HTML through Jinja2 |
| Tests | pytest |
| Quality | Ruff, mypy, Bandit, pip-audit |
| CI | GitHub Actions |
| Lab | Docker Compose |

### Structure

```text
server-security-checker/
  src/ssc/
    cli.py
    models.py          # Finding, Severity, Status, ScanResult
    collectors/        # Read raw data from files and commands
    checks/            # Pure logic: data in, finding out
    reporters/         # JSON, Markdown, HTML
  lab/
    vulnerable/
    hardened/
    compose.yaml
  tests/
    fixtures/
  docs/
    checks.md
    decisions.md
    sample-report.md
  README.md
```

Keep collectors and checks separate. Checks must be testable with saved fixtures, without a real server.

### Finding format

Each result has: `id`, `title`, `status` (`PASS`, `FAIL`, `SKIPPED`), `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `target`, `evidence`, `why_it_matters`, `how_to_fix`, `reference`.

### Commands

```text
ssc scan --host                        # Current Linux machine
ssc scan --docker                      # Containers on the local Docker daemon
ssc scan --host --docker --format html --output report.html
ssc list-checks
```

Exit codes: `0` no failures at or above the threshold, `1` failures found, `2` tool error. Set the threshold with `--fail-on high`.

## 5. Checks for version 1

### Linux

| ID | Check |
|---|---|
| LNX-001 | SSH allows direct root login |
| LNX-002 | SSH allows password authentication |
| LNX-003 | SSH allows empty passwords |
| LNX-004 | An account other than root has UID 0 |
| LNX-005 | `/etc/shadow` permissions are too open |
| LNX-006 | World-writable files exist in `/etc` |
| LNX-007 | Services listen on all network interfaces |

For SSH, prefer the effective configuration from `sshd -T`. If it is unavailable, parse the files, including `Include` and drop-in files, and note the limitation.

LNX-007 needs context: listening on all interfaces is not always wrong. Report what is exposed and let the user supply an allowlist.

### Docker

| ID | Check |
|---|---|
| DKR-001 | Container runs as root |
| DKR-002 | Container runs in privileged mode |
| DKR-003 | Docker socket is mounted inside a container |
| DKR-004 | Container uses the host network |
| DKR-005 | Port is published on all interfaces |
| DKR-006 | Risky Linux capabilities are added |
| DKR-007 | Environment variable names suggest a plain-text secret |
| DKR-008 | No memory limit is set |

## 6. Lab

- `vulnerable`: contains a deliberate failure for each check that can be shown safely.
- `hardened`: the same services with those settings corrected.
- Keep an expected-results file for both, so tests can compare them with actual scans.
- A container is not a full server. If a check cannot be shown realistically in one, test it with fixtures and say so in the README.
- For privileged mode and Docker socket checks, use saved `docker inspect` fixtures instead of running a dangerous container.

## 7. Milestones

Stop after each milestone, show me what works, and wait for my go-ahead.

### M1: One check, end to end
Repo setup, models, CLI, LNX-001, JSON output and tests.
**Done when:** `ssc scan --host` reports LNX-001 correctly for both a weak and a safe SSH configuration.

### M2: Lab and Linux checks
Lab containers and LNX-002 to LNX-007.
**Done when:** vulnerable and hardened scans match the expected results.

### M3: Docker checks
DKR-001 to DKR-008.
**Done when:** every check has pass, fail and skipped tests where they apply.

### M4: Reports
Markdown and HTML reports, sorted by severity, with a short summary first.
**Done when:** a non-specialist can tell what to fix first.

### M5: CI and portfolio release
GitHub Actions, README, `docs/checks.md`, a real sample report and a v1.0.0 tag.
**Done when:** a fresh clone works using only the README.

**Minimum version I can apply with: M1 to M3, plus a README and one real sample report.**

## 8. Testing

- Every check: at least one passing and one failing fixture, plus missing data or permission denied.
- Test malformed input. A broken config must not crash the whole scan.
- HTML-escape all evidence, because scanned data is untrusted.
- An integration test runs against both lab environments.
- Run Ruff, mypy, Bandit and pytest before saying a milestone is done, and show the actual output.

## 9. README must include

1. What it does, and a screenshot from a real run
2. A quick start that takes three commands or fewer
3. A before-and-after table for the vulnerable and hardened labs
4. The list of checks and why each matters
5. Architecture in one small diagram
6. Known limits, including false positives
7. An authorised-use notice
8. "What I built and what I learned", written by me

## 10. How to work with me

The job application asks which parts I did myself, so I must understand and own this code.

- Before each milestone, give a short plan and explain any new security idea in plain English.
- Leave the core logic of LNX-001, LNX-007 and DKR-001 for me to write. Give me the function signature, failing tests and hints, then review my attempt.
- After each check, ask me one interview-style question about it.
- Record design choices and who made them in `docs/decisions.md`.
- Make small commits with clear messages. Ask before pushing, publishing or adding a large dependency.
- If something in this brief is wrong or impractical, say so and suggest an alternative.

## 11. First action

Do not write code yet. First:

1. Check my operating system, Python version and Docker installation.
2. Tell me what will not work on my machine. On macOS and Windows, host checks must run inside a Linux container or virtual machine.
3. Give me a short plan for M1.
4. Wait for my approval.
