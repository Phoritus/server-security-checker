# Real-world tests

The lab in this project is made for `ssc`, so it proves only that `ssc` finds problems that were planted for it. These tests ask a harder question: does `ssc` find problems in real software, real attacks and real setup files that nobody wrote for it?

Short answer: yes, for the kind of problem it is made for. The tests also found a bug in `ssc` 1.0.0 and seven kinds of problem that it missed. Version 1.1.0 fixes the bug and finds all seven.

| Test | Size | Result with 1.1.0 |
|---|---|---|
| Public Docker setup files | 834 services from 543 files | 9,174 answers, 0 different from an independent script |
| A real vulnerability, CVE-2019-5021 | 2 official Alpine images | Found in the old image, not reported in the fixed one |
| Open Docker API, a common way to attack servers | 3 real Docker daemons | The open one is found, the two safe ones pass |
| Bug bounty reports, one attack and popular tools | 10 setups | 110 answers predicted before the scan, 0 different |
| Linux systems with their default SSH server | 9 systems | 81 answers, 0 different from standard Linux tools |

**No live website or company was scanned.** `ssc` works from inside a server, and testing the systems of others needs their permission. Public reports and real images were rebuilt on one computer instead.

The pictures of a terminal show the saved output of real runs. Lines that start with `#` are explanations, file paths are shortened, and long output is cut where the picture says so.

## Test 1: 834 public setup files

Three public collections were used:

- [Vulhub](https://github.com/vulhub/vulhub): practice setups for real vulnerabilities.
- [Awesome Compose](https://github.com/docker/awesome-compose): examples from Docker.
- [Compose Examples](https://github.com/Haxxnet/Compose-Examples): setups for popular self-hosted software. `ssc` was not changed for this collection before its first scan.

A script created each service as a container that never starts. A second set of rules, which shares no code with `ssc`, worked out the right answers straight from the files. The script works in groups of 50, because creating hundreds of containers together made Docker stop answering on the test computer. The picture below comes from an earlier scan of all 834 at once.

**The first try found a bug.** `ssc` 1.0.0 put all container IDs into one command. With hundreds of containers that command is too long for Windows, and `ssc` wrongly said that Docker could not be reached. Now it asks in groups of 100.

![Version 1.0.0 stops with an error. Version 1.1.0 scans all 834 containers and reports 2,526 findings](real-world/before-after.png)

What `ssc` 1.1.0 found:

| Problem | Services |
|---|---|
| No memory limit (DKR-008) | 829 |
| Runs as root (DKR-001) | 805 |
| Port open to every network (DKR-005) | 571 |
| Plain-text secret in a variable (DKR-007) | 283 |
| Docker socket inside the container (DKR-003) | 13 |
| Risky capability (DKR-006) | 12 |
| Host network (DKR-004) | 6 |
| Privileged mode (DKR-002) | 3 |
| Sensitive host path (DKR-011) | 3 |
| Security filter switched off (DKR-010) | 1 |

These numbers describe examples, not real servers. Many of the examples are insecure on purpose.

### How good is the search for secrets?

DKR-007 guesses from the name of a variable, so it can be wrong. The first scan of the third collection gives a fair picture, because its names had never been seen before:

- It reported 100 different names. About 90 hold a secret. 10 are false alarms, such as `SECRET_PORT` and `ALLOW_EMPTY_PASSWORD`.
- It missed about 13 names that hold a secret, such as `TV_PW`, `APP_KEY` and `COOKIE_SIGNING_SALT`.

Claude, the AI assistant that wrote these tests, sorted the names by reading them, so the numbers are not exact. Afterwards the rule was improved: `PW`, `APP_KEY` and `PRESHARED_KEY` now count, and a value such as `yes` or `false` does not. Names such as `COOKIE_SIGNING_SALT` are still missed.

## Test 2: a real vulnerability in Alpine Linux

[CVE-2019-5021](https://nvd.nist.gov/vuln/detail/CVE-2019-5021) is rated 9.8 of 10. The official Alpine Linux images 3.3 to 3.9 had a root account with an empty password. Version 1.0.0 could not see this, so LNX-008 was added.

![ssc reports a critical finding in alpine 3.5 and none in alpine 3.21. In the old image the user nobody becomes root without a password](real-world/cve-2019-5021.png)

The last part of the picture checks the finding without `ssc`. In the old image, a user without any rights becomes root and is never asked for a password. In the fixed image, the same command asks for one.

**An important detail:** in the plain image this attack does not work yet. It works after a program that checks `/etc/shadow` is installed, such as `su` from the `shadow` package. This matches the [notice from Alpine Linux](https://www.alpinelinux.org/posts/Docker-image-vulnerability-CVE-2019-5021.html). `ssc` reports the empty password in both cases.

## Test 3: the open Docker API

Whoever can use the Docker API controls the whole server. In 2025, [attackers searched for open Docker APIs](https://thehackernews.com/2025/06/hackers-exploit-misconfigured-docker.html), started a container with the disk of the server inside it, and added their own login key. LNX-009 looks for this mistake.

![ssc fails the open daemon and passes the two safe ones. A stranger gets an answer only from the open one](real-world/docker-api.png)

The second daemon is the hard case. Its setting `tcp://:2375` looks open to everyone, but Docker then listens only on `127.0.0.1`. A tool that reads only the setting would raise a false alarm. `ssc` also checks which ports are really open.

## Test 4: bug bounty reports and popular tools

These are the settings of real cases, copied into [the lab](../lab/compose.real-world.yaml). The containers are created but never started.

![The start of the ssc report for the ten setups](real-world/report.png)

| Case | What `ssc` finds |
|---|---|
| [HackerOne 1442118](https://hackerone.com/reports/1442118): escape from a shared GitLab build runner | Privileged mode (DKR-002) |
| [HackerOne 1332433](https://hackerone.com/reports/1332433): an open Portainer that controlled 17 containers | Docker socket (DKR-003) and open port (DKR-005) |
| [The 2025 attack on Docker APIs](https://thehackernews.com/2025/06/hackers-exploit-misconfigured-docker.html) | The whole host disk, writable (DKR-003, DKR-011) |
| Netdata | Eight findings, such as host processes (DKR-009) and AppArmor off (DKR-010) |
| cAdvisor, Home Assistant | Privileged mode (DKR-002) |
| node_exporter, Watchtower | The host disk or the Docker socket (DKR-003) |
| WireGuard Easy, Pi-hole | Risky capabilities (DKR-006) |

A finding in a popular tool is not a bug in that tool. A monitoring tool may need these rights. The report shows the risk, so that the owner can decide.

## Test 5: real Linux systems

Each system was started in a container. Its own SSH server was installed with the default settings and scanned. The answers were compared with standard tools: `sshd -T`, `awk`, `stat`, `find` and `ss`.

| System | Root login by SSH (LNX-001) | Password login (LNX-002) | Differences |
|---|---|---|---|
| CentOS 7 | **With a password, HIGH** | Allowed | 0 |
| Amazon Linux 2023 | Only with a key, LOW | Not allowed | 0 |
| Alpine 3.21, Arch Linux, Debian 12, Fedora 43, Rocky Linux 9, Ubuntu 16.04, Ubuntu 24.04 | Only with a key, LOW | Allowed | 0 |

Every system also opens SSH to every network (LNX-007). That is normal for a new server. No Docker daemon ran on them, so LNX-009 had nothing to find. A tenth system, openSUSE Leap 15.6, gave no result, because installing its SSH server took too long.

## What these tests do not prove

- **`ssc` does not find bugs inside programs.** For example, [HackerOne 694181](https://hackerone.com/reports/694181), which paid $2,000, was a mistake in how a program handled file links. No setting shows it, so `ssc` cannot find it. Many bug bounty reports are of this kind.
- `ssc` found no new, unknown vulnerability. It recognises known mistakes.
- The answers of the independent script follow the written rules of `ssc`. The script finds mistakes in the code, but not mistakes in the rules.
- In tests 1 and 4 a harmless image replaced the real one. If the real image chooses a normal user by itself, DKR-001 would pass there.
- The Linux systems ran in containers. A full server has more services.

## Run the tests yourself

You need Docker and uv.

```bash
lab/run.sh                      # Includes test 4, also runs on GitHub for every change
lab/real-linux.sh               # Tests 2 and 3
uv run lab/public_setups.py     # Test 1
```

The last two also run on GitHub when the code or the lab changes. Each took about one minute there on 29 December 2026, with the same results as in this report.

The second script does not repeat the attack with `su` or the calls from a stranger. Those, and test 5, were done by hand.
