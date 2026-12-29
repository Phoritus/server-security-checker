# Server Security Checker

Run one command and get a prioritised, plain-English security report for a Linux and Docker server.

`ssc` looks for 20 risky settings. For each problem it says what is wrong, why it matters and how to fix it. It only reads settings and never changes the system.

**Only scan systems that you own or have permission to check.**

![The start of a real report from the vulnerable lab](docs/report.png)

**Tested outside its own lab:** on 834 public Docker setups, all 9,174 answers of `ssc` matched an independent script, and it finds a real vulnerability rated 9.8 of 10 in an official Linux image. [The real-world tests](docs/real-world-tests.md) show the proof and the limits.

See the full sample reports for [a Linux server](docs/sample-report-linux.md) and [Docker containers](docs/sample-report-docker.md).

## Try it in the lab

You need Linux, macOS or WSL, with [Docker](https://docs.docker.com/get-started/get-docker/) and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```bash
git clone https://github.com/Phoritus/server-security-checker.git
cd server-security-checker
lab/run.sh
```

The script builds a badly configured server and a well configured one, scans them, compares every result with the expected one, and removes the lab. If everything works, the last line is `Success: every scan matched.` The reports are in `reports/`.

| Lab scan | Vulnerable | Hardened |
|---|---|---|
| Linux server (9 checks) | 9 findings | 0 findings, 9 passed |
| Docker app (11 checks) | 3 findings | 0 findings, 11 passed |
| 8 never-started containers | 8 findings, one planted in each | not applicable |
| 10 real setups, never started | 45 findings | not applicable |

## Scan your own system

Install `ssc` from the cloned folder with `uv tool install .`, then run a scan:

```bash
ssc scan --host                                          # This Linux system
ssc scan --docker                                        # Running containers
ssc scan --host --docker --format html --output report.html
ssc scan --host --allow-port 22/tcp                      # Accept a port that is open on purpose
ssc list-checks
```

`ssc` works without root and skips what it cannot read. **Skipped does not mean safe.** If root would help, `ssc` shows the exact command to run.

| Exit code | Meaning |
|---|---|
| `0` | No findings at or above the level set by `--fail-on` (default: `low`) |
| `1` | At least one finding at or above that level |
| `2` | The scan had an error, or nothing could be checked |

## What it checks

| ID | Problem | Severity |
|---|---|---|
| LNX-001 | SSH allows direct root login | HIGH, or LOW if only with a key |
| LNX-002 | SSH allows password authentication | MEDIUM |
| LNX-003 | SSH allows empty passwords | HIGH |
| LNX-004 | An account other than root has UID 0 | CRITICAL |
| LNX-005 | `/etc/shadow` permissions are too open | HIGH |
| LNX-006 | World-writable files exist in `/etc` | HIGH |
| LNX-007 | Services listen on all network interfaces | MEDIUM |
| LNX-008 | An account has an empty password | HIGH, or CRITICAL for root |
| LNX-009 | Docker API accepts anyone from the network | CRITICAL |
| DKR-001 | Container runs as root | MEDIUM |
| DKR-002 | Container runs in privileged mode | CRITICAL |
| DKR-003 | Docker socket is mounted inside a container | CRITICAL |
| DKR-004 | Container uses the host network | MEDIUM |
| DKR-005 | Port is published on all interfaces | MEDIUM |
| DKR-006 | Risky Linux capabilities are added | HIGH |
| DKR-007 | Environment variables seem to hold a plain-text secret | MEDIUM |
| DKR-008 | No memory limit is set | LOW |
| DKR-009 | Container shares the process list of the host | HIGH |
| DKR-010 | Security filters of a container are switched off | MEDIUM |
| DKR-011 | Sensitive host path is mounted inside a container | HIGH, or MEDIUM if read-only |

The severity levels are this project's own judgement, not an official score. [The check reference](docs/checks.md) explains why each check matters, its exact rule and its known limits.

## How it works

```mermaid
flowchart LR
    A[Linux files<br>and commands] --> C[Collectors<br>read the settings]
    B[docker inspect] --> C
    C --> D[Checks<br>decide]
    D --> E[Results<br>PASS, FAIL or SKIPPED]
    E --> F[Reports<br>JSON, Markdown, HTML]
```

Collectors read data and make no decisions. Checks decide and read nothing. That is why every rule can be tested without a real server. [The project guide](docs/project-guide.md) explains the whole project for a beginner, and [docs/adr](docs/adr) records the important decisions.

## Known limits

- `ssc` looks for 20 specific problems. A clean report does not prove that a system is secure, and this is not a CIS Benchmark tool.
- Some findings can be fine for your system, such as a web server that is meant to be public. Read the reason before you change anything.
- `ssc` does not read firewall rules, so an open port may still be blocked.
- SSH `Match` blocks can change the rules for some users. `ssc` checks only the general rules.
- A secret in a variable with an unusual name, such as `NEO4J_AUTH`, is not found.
- **A lab container is not a full server.** The Linux lab containers run as root because they stand in for whole servers, so the Docker scan of the lab leaves them out.

## Safety of the lab

The lab is deliberately insecure, but it publishes no ports, its running containers have no route out, and its passwords are fake.

> **Warning: never start the containers in `lab/compose.never-start.yaml` and `lab/compose.real-world.yaml`.** They have settings that could give a container control of your computer. The lab only creates them, so that `ssc` can read their settings.

To remove the lab's containers, networks and built images, run `lab/run.sh clean`. Your reports in `reports/` and the downloaded base images stay.

## Development

```bash
uv run pytest
uv run ruff check . && uv run mypy && uv run bandit -q -r src
```

GitHub runs these checks and the full lab for every pull request.

## Who made what

The project owner wrote the brief, chose the scope and safety rules, and wrote the first part of LNX-001. Claude, an AI assistant, wrote most of the code, tests and documents. Each file in [docs/adr](docs/adr) says who made that decision.
