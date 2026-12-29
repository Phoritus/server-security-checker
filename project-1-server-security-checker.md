# Project 1: Server Security Checker

You are helping me build this project in Claude Code. This file is the full brief. Follow it for the whole project.

## 1. Current state

- Finished: M1 to M5, released as 1.0.0. Version 1.1.0 added real-world tests and five checks. See `docs/project-guide.md`.
- The repository lives in WSL Ubuntu at `~/code/server-security-checker`, never under `/mnt/c`, so Linux file permissions behave normally.
- Target: the minimum version (M1 to M3, a README and one real sample report). M4 and M5 are extras. No confirmed deadline, but the job says "starting now", so keep the scope small.
- Terms are defined in `GLOSSARY.md`. Use them exactly.
- Working name: `server-security-checker`. The command is `ssc`.
- Me: Computer Science student. Comfortable with Python, FastAPI, Docker, GitHub Actions and SonarQube. New to Linux hardening and networking, so explain those as we go.
- Purpose: a portfolio project for a Security Intern application. The role reviews the security setup of Linux and Docker servers, checks client systems, and writes security documents.

## 2. Goal

Build a read-only Python command-line tool that checks a Linux system and its Docker containers for risky settings, then writes a report saying what is wrong, why it matters and how to fix it.

One-sentence pitch: "Run one command and get a prioritised, plain-English security report for a Linux and Docker server."

### Success looks like

1. The lab scans find every planted problem in the vulnerable lab and the never-started containers.
2. The same scans on the hardened lab report none of those problems.
3. Anyone with Docker and uv, on Linux, macOS or WSL, can reproduce both results from the README.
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
   - `docker inspect` output contains environment variable values. Never save raw output from real containers.
   - Make fixtures only from the lab, with fake values.
   - Redact values before they reach results, logs or reports.
4. **No invented results.** Every number, finding and screenshot in the docs must come from a real run.
5. **Unknown is not a pass.** If a check lacks permission or data, return `SKIPPED` with the reason. Always show the `SKIPPED` count, so it is never mistaken for a pass.
6. **Safe commands.** Call subprocesses with argument lists and timeouts. Never use `shell=True`.
7. **Lab isolation.** Publish no lab ports. The only exception is the DKR-005 never-started container, whose port never opens. If a port is ever needed, bind it to `127.0.0.1` only. Use fake credentials, clearly labelled.
8. **Do not mount the Docker socket** into a container without asking me first and explaining the risk.
   - Approved exception: the DKR-003 lab container, which is created but never started, under the conditions in section 6.

## 4. Technical design

| Area | Choice |
|---|---|
| Language | Python 3.12+, type hints throughout |
| Environment | WSL Ubuntu, uv with Python 3.12 |
| CLI | Typer |
| Data models | Pydantic |
| Docker data | The `docker` command with JSON output, not the Python SDK |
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
    models.py          # Result, Severity, Status, ScanResult
    collectors/        # Read raw data from files and commands
    checks/            # Pure logic: data in, result out
    reporters/         # JSON, Markdown, HTML
  lab/
    vulnerable/
    hardened/
    expected/                  # Expected results for each scan
    compose.linux.yaml
    compose.vulnerable.yaml
    compose.hardened.yaml
    compose.never-start.yaml   # Dangerous settings: create only, never start
    run.sh                     # Build, scan and compare
  tests/
    fixtures/
  docs/
    checks.md
    adr/               # One short file per important decision
    sample-report.md
  GLOSSARY.md
  README.md
```

Keep collectors and checks separate. Checks must be testable with saved fixtures, without a real server.

### Result format

A **Result** is any outcome. A **Finding** is only a Result whose status is `FAIL`.

Each Result has: `id`, `title`, `status` (`PASS`, `FAIL`, `SKIPPED`), `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `target`, `evidence`, `why_it_matters`, `how_to_fix`, `reference`.

- Give one Result per check per target. DKR-001 on five containers gives five Results.
- If a check finds many items on one target, such as LNX-006, give one Result with a capped list and the total count.
- Label every container target with its state, such as running or created.

### Permissions and incomplete data

- `ssc` works as a normal user, never calls `sudo` itself, and skips what it cannot read.
- When root is needed, suggest a command that works with a uv install, where `sudo ssc` may not be found. Show the exact path only in the terminal, never in the report, because the path can contain a username. Test the suggested command.
- A problem found in a partial search is still a `FAIL`, and the evidence says the search was incomplete. A partial search that finds nothing is `SKIPPED`, never `PASS`.

### Severities

Each check has one fixed severity. LNX-001 is the only exception. These levels are our own judgement, not an official score, and the docs must say so.

| Severity | Checks |
|---|---|
| CRITICAL | LNX-004, DKR-002, DKR-003 |
| HIGH | LNX-001 (`yes`), LNX-003, LNX-005, LNX-006, DKR-006 |
| MEDIUM | LNX-002, LNX-007, DKR-001, DKR-004, DKR-005, DKR-007 |
| LOW | LNX-001 (key-only), DKR-008 |

LNX-003 is HIGH rather than CRITICAL because it can only be used if an account really has an empty password.

### Commands

```text
ssc scan --host                        # Current Linux machine
ssc scan --docker                      # Running containers on the local Docker daemon
ssc scan --docker --include-stopped    # Also containers that are not running (used for the lab)
ssc scan --docker --project <name>     # Only this Compose project's containers (repeatable)
ssc scan --host --allow-port 22/tcp    # Accept an exposed port for LNX-007 (repeatable)
ssc scan --host --docker --format markdown --output report.md
ssc list-checks
```

- `ssc scan` needs `--host`, `--docker` or both. Otherwise it shows help and exits with `2`.
- JSON goes to standard output unless `--output` is given. A short summary, with the skipped count, goes to standard error.
- If `--project` matches only stopped containers, the error suggests `--include-stopped`.

| Exit code | Meaning |
|---|---|
| `0` | No Findings at or above the threshold |
| `1` | At least one Finding at or above the threshold |
| `2` | Tool error, Docker cannot be reached, a `--project` name matches no containers, or every check was skipped |

- `--fail-on` sets the threshold. The default is `low`, so any Finding exits with `1`.
- `2` wins over `1`.
- If the host scan works but Docker cannot be reached, still write the host Results and exit with `2`.
- Skipped checks do not otherwise change the exit code. Always show their count and reasons.

`--format html` is added in M4.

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

For SSH, prefer the effective configuration from `sshd -T`. If it is unavailable, parse the files, including `Include` and drop-in files, and note the limitation. If an included file cannot be read, the check is `SKIPPED`. If no SSH server is installed, LNX-001 to LNX-003 are `SKIPPED`.

LNX-001 passes only when `PermitRootLogin` is `no`. `yes` is a HIGH Finding. The key-only settings (`prohibit-password`, `without-password` and `forced-commands-only`) are a LOW Finding. Known limit: sshd `Match` blocks can change settings for some users or addresses.

LNX-005 passes only if root owns `/etc/shadow`, other users have no access and the group cannot write. Group read is allowed only for `root` or `shadow`.

LNX-006 covers files and folders in `/etc`, because anyone who can write to a folder can change what is in it. Folders with the sticky bit still fail: it stops users deleting each other's files, but not adding new ones. Ignore symbolic links. Evidence lists the first 20 paths and the total.

LNX-007 needs context: listening on all interfaces is not always wrong.

- Fail for any TCP or UDP port that listens on `0.0.0.0`, `[::]` or `*` and is not allowed with `--allow-port`. Nothing is allowed by default.
- Loopback passes.
- Evidence also lists allowed ports, and services on a specific non-loopback address, because that address could be public. Those services do not cause a failure, which is a known limit.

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

DKR-001 fails when the container's configured user is empty, `root` or `0`, including `0:0`, `root:root` and `0:root`. Known limits: a custom username could still map to UID 0, and some images start as root and then switch to a safer user.

DKR-002 also covers capabilities, because a privileged container already has all of them. Explain this in the docs.

DKR-003 fails for `docker.sock` under `/var/run` or `/run`, for rootless sockets such as `/run/user/1000/docker.sock`, and when a parent folder of one is mounted. Read-only mounts fail too, because they do not stop commands being sent through the socket. Known limit: custom socket paths.

DKR-005 reads ports from `HostConfig.PortBindings` for every container, because a container that never started has no active ports. For running containers it also reads the active ports, because `docker run -P` picks ports at start. Remove duplicates. Treat an empty `HostIp` as all interfaces.

DKR-006 fails for added `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, `NET_ADMIN` or `BPF`, with or without the `CAP_` prefix. Other added capabilities appear in the evidence without failing.

DKR-007 matches variable names in any letter case.

- Names containing `PASSWORD`, `PASSWD`, `SECRET`, `API_KEY`, `APIKEY`, `ACCESS_KEY`, `PRIVATE_KEY` or `CREDENTIAL` fail.
- `TOKEN` must be a whole word between underscores. `HF_TOKEN` fails, but `MAX_TOKENS` and `TOKENIZERS_PARALLELISM` do not. Test these names.
- Ignore empty values and names ending in `_FILE`.
- The collector keeps only the name and whether a value exists.
- Since version 1.1.0, a password inside an address such as `DATABASE_URL` is also found. `docs/checks.md` has the current rules.

## 6. Lab

The lab is four Compose projects, each with its own file:

| Project | Contents |
|---|---|
| `ssc-lab-linux` | A vulnerable and a hardened Ubuntu container, each with SSH and a small web service. For host scans only |
| `ssc-lab-vulnerable` | One app that runs as root, has a fake password variable and has no memory limit |
| `ssc-lab-hardened` | The same app, passing every Docker check |
| `ssc-lab-never-start` | Five never-started containers, for DKR-002 to DKR-006 |

- The Linux containers run as root because they stand in for whole servers. Say so in the README.
- Install `ssc` in the Linux lab images and run host scans there with `docker compose exec`. There is no remote-scan feature.
- Run Docker scans outside the lab, so nothing needs a working Docker socket mount.
- `lab/run.sh` builds the lab, runs the scans, compares them with the expected-results files and explains any failure clearly. It needs Docker and uv.
- Generate SSH host keys when a lab container starts. Never commit them. Installing SSH creates keys in the image, so the build must delete them.
- `sshd -T` needs root, host keys and the `/run/sshd` folder.
- A container is not a full server. Say so in the README. If a check cannot be shown realistically in one, test it with fixtures and say that too.

### Never-started containers

DKR-002 (privileged), DKR-003 (Docker socket), DKR-004 (host network), DKR-005 (public port) and DKR-006 (risky capabilities) are shown with containers that are created but never started. `docker inspect` still reports their settings, but nothing runs and no port opens.

- Keep them in `lab/compose.never-start.yaml`, so a normal `docker compose up` cannot start them.
- Use a minimal image, the command `true` and `restart: "no"`.
- Use one container per risky setting.
- Put a clear warning in the file and in the README, plus a cleanup command.
- Give this Compose file its own project name, so the cleanup command removes only these containers.
- Scan them with `--include-stopped`, and use `--project` so unrelated containers on the machine stay out of the results.

## 7. Milestones

Stop after each milestone, show me what works, and wait for my go-ahead.

### M1: One check, end to end
Repo setup, models, CLI, LNX-001, JSON output, tests, and a small version of the two Linux lab containers with only SSH in them.
**Done when:** `ssc scan --host` reports LNX-001 correctly for both a weak and a safe SSH configuration.

### M2: Lab and Linux checks
The remaining Linux lab problems and LNX-002 to LNX-007.
**Done when:** vulnerable and hardened scans match the expected results.

### M3: Docker checks
DKR-001 to DKR-008, and a simple Markdown report.
**Done when:** every check has pass, fail and skipped tests where they apply, and a real scan produces a readable Markdown report.

### M4: Reports
HTML report, and a polished Markdown report, both sorted by severity with a short summary first.
**Done when:** a non-specialist can tell what to fix first.

### M5: CI and portfolio release
GitHub Actions, README, `docs/checks.md`, a real sample report and a v1.0.0 tag.
**Done when:** a fresh clone works using only the README.

**Minimum version I can apply with, and the target: M1 to M3, plus a README and one real sample report. M4 and M5 are extras.**

## 8. Testing

- Every check: at least one passing and one failing fixture, plus missing data or permission denied.
- Test malformed input. A broken config must not crash the whole scan.
- HTML-escape all evidence, because scanned data is untrusted.
- An integration test runs against both lab environments.
- Run Ruff, mypy, Bandit and pytest before saying a milestone is done, and show the actual output.

## 9. README must include

1. What it does, and a screenshot from a real run. The sample report comes only from the vulnerable lab. Check it for my username, hostname and personal paths before publishing
2. A quick start that takes three commands or fewer
3. A before-and-after table for the vulnerable and hardened labs
4. The list of checks and why each matters
5. Architecture in one small diagram
6. Known limits, including false positives, and that a lab container is not a full server
7. An authorised-use notice, the never-started container warning and a cleanup command for the whole lab
8. "What I built and what I learned", written by me

## 10. How to work with me

The job application asks which parts I did myself, so I must understand and own this code.

- Before each milestone, give a short plan and explain any new security idea in plain English.
- Changed on 2026-12-29: I asked Claude to write all remaining code, including LNX-007, DKR-001 and the rest of LNX-001. I had first planned to write those three myself.
- After each check, ask me one interview-style question about it.
- Record important decisions only, one short file each, in `docs/adr/`. Give each a "Decided by" line that is honest about which were Claude's suggestions that I accepted.
- Make small commits with clear messages. Ask before pushing, publishing or adding a large dependency.
- If something in this brief is wrong or impractical, say so and suggest an alternative.

## 11. First action

Do not write code yet.

1. Done: checked the operating system, Python and Docker. Host checks cannot run on Windows itself, so they run in WSL and the lab.
2. Done: finished the design questions.
3. Give me a short plan for M1.
4. Wait for my approval.
