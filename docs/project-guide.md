# Project guide

This guide explains the whole project in plain English. You do not need to know anything about security first. Read it from top to bottom once, then use the last two sections to prepare for an interview.

## The project in one minute

Think of a **home inspector, but for servers**. The inspector checks each lock, writes a report, and changes nothing. `ssc` does the same for a Linux server and its Docker containers. It looks for 20 known mistakes, sorts them by how serious they are, and explains how to fix each one.

## Words you need

| Word | Meaning |
|---|---|
| Server | A computer that other people or programs connect to |
| root | The master account on Linux. It can do anything |
| SSH | A way to log in to a server from far away |
| Port | A numbered door on a computer. Programs wait behind it for connections |
| Container | A closed box that runs one program, made by Docker |
| Host | The computer that the containers run on |
| JSON | A text format that programs can read easily |
| Check | One rule about one risky setting, such as LNX-001 |
| Finding | A check that failed, so a problem was found |

[The glossary](../GLOSSARY.md) has the exact terms that the project uses.

## How a scan works

When you run `ssc scan --host`, four things happen in order:

1. **The command starts.** `cli.py` reads your options.
2. **Collectors read the settings.** They look at files such as `/etc/passwd`, or run a command such as `sshd -T`. They decide nothing.
3. **Checks decide.** Each check gets that data and answers `PASS`, `FAIL` or `SKIPPED`. Checks never touch the system.
4. **A reporter writes the report** as JSON, Markdown or HTML.

### Follow one check from start to finish

This is what happens for LNX-001, the check that you started:

1. `collectors/ssh.py` asks the SSH server for its settings. One line of the answer is `permitrootlogin yes`.
2. `checks/ssh.py` looks at the value. `yes` means that root can log in, so the answer is `FAIL`.
3. The report shows a HIGH finding, with the reason and the fix.

If you understand these three steps, you understand the other 19 checks too. Only the setting and the rule are different.

## Where everything is

| Place | What it does |
|---|---|
| `src/ssc/cli.py` | The `ssc` command and its options |
| `src/ssc/scan.py` | The list of all checks, and the code that runs them |
| `src/ssc/collectors/` | Reads data from Linux and Docker |
| `src/ssc/checks/` | The rules. **Start reading here** |
| `src/ssc/reporters/` | Writes the reports |
| `tests/` | Small programs that ask the code questions with known answers |
| `lab/` | Practice servers, one badly configured and one well configured |
| `docs/checks.md` | Every check with its exact rule and limits |

## The 20 checks as simple questions

**The Linux server**

1. Can the master account log in from far away? (LNX-001)
2. Is a password enough to log in? (LNX-002)
3. Is an empty password allowed? (LNX-003)
4. Is there a hidden second master account? (LNX-004)
5. Can the wrong people open the password file? (LNX-005)
6. Can anyone change the system's settings? (LNX-006)
7. Which programs can be reached from the network? (LNX-007)
8. Does any account open without a password? (LNX-008)
9. Can strangers give orders to Docker? (LNX-009)

**The Docker containers**

1. Is the program in the box the master of the box? (DKR-001)
2. Were the walls of the box taken away? (DKR-002)
3. Does the box contain the control panel for all boxes? (DKR-003)
4. Does the box share the host's network? (DKR-004)
5. Is one of its doors open to everyone? (DKR-005)
6. Did it get dangerous extra powers? (DKR-006)
7. Is a password lying around in plain text? (DKR-007)
8. Can it use up all the memory? (DKR-008)
9. Can it see every program that runs on the host? (DKR-009)
10. Were the guards at the walls sent home? (DKR-010)
11. Does it hold a private folder of the host? (DKR-011)

## The four most important ideas

**"I don't know" is never "safe".** If `ssc` cannot read something, it answers `SKIPPED`. A false `PASS` is dangerous, because people stop looking.

**Reading and deciding are separate.** Because checks only get data, a test can hand them fake data. That is how hundreds of tests can run in about a second.

**Secrets never enter the report.** Docker's output contains real passwords. `ssc` keeps the variable's name and throws the value away at once.

**The most dangerous examples never run.** The lab creates 18 risky containers but never starts them. Docker still reports their settings, so `ssc` can check them safely.

## See it yourself

```bash
lab/run.sh keep
docker compose -f lab/compose.linux.yaml exec vulnerable ssc scan --host
docker compose -f lab/compose.linux.yaml exec hardened ssc scan --host
lab/run.sh clean
```

The first command builds the practice servers and leaves them in place. The next two scan the bad server and the good one. The last command removes the lab. Compare the two answers, then open `lab/vulnerable/` and `lab/hardened/` to see which settings are different.

On Windows, turn on your Ubuntu system in Docker Desktop first, under **Settings > Resources > WSL integration**.

## Does it work in the real world?

At first `ssc` was tested only with problems that were planted for it. That is like an exam where you wrote the questions yourself. So version 1.1.0 was tested with material from outside:

- **834 real setup files.** They exposed a real bug: with hundreds of containers, `ssc` 1.0.0 stopped with an error.
- **CVE-2019-5021.** A CVE is a public number for a known vulnerability. In old Alpine Linux images, root had an empty password. `ssc` finds it.
- **Bug bounty reports.** Companies pay people who report security problems. Two of these reports are about risky Docker settings, and `ssc` finds those settings. It cannot find a mistake inside a program.

[The real-world tests](real-world-tests.md) have the numbers, the pictures and the limits.

## Look back at the changes

Every part was added in its own pull request, which explains the reason, the change and its effect:

| Pull request | Part |
|---|---|
| 1 | The first Linux lab |
| 2 | LNX-001 |
| 3 | LNX-002 and LNX-003 |
| 4 | LNX-004 to LNX-006 |
| 5 | LNX-007 and the lab script |
| 6 | DKR-001 to DKR-004, and DKR-006 |
| 7 | DKR-005, DKR-007 and DKR-008 |
| 8 | Markdown and HTML reports |
| 9 | Automatic checks on GitHub |
| 10 | Documents and version 1.0.0 |
| 11 | Two fixes after the first tests with real setup files |
| 12 | DKR-009 to DKR-011, and ten real setups in the lab |
| 13 | LNX-008 and LNX-009, and a lab with real vulnerable images |
| 14 | The real-world test report |
| 15 | Fixes after an automatic code review, and version 1.1.0 |

## Questions to practise

Try to answer each question aloud before you read the answer.

**Why does a skipped check not count as a pass?**
The tool could not look, so a problem may still be there. Calling it safe would be a guess.

**Why is the Docker socket so dangerous, even as a read-only mount?**
It is the control panel for Docker. "Read-only" protects the file itself, but commands still pass through it. An attacker could start a new container with full access to the host.

**`PasswordAuthentication` is `no`. Can someone still log in with a password?**
Yes. Keyboard-interactive login with PAM can also ask for a password, so LNX-002 checks both.

**Why does a second account with UID 0 matter?**
Linux gives root's power to the number 0, not to the name "root". Any account with that number is root.

**Is a port on `0.0.0.0` always a problem?**
No. A public web server needs it. That is why LNX-007 lets the owner accept a port with `--allow-port`, and still shows it.

**How do you know that the tool works on real systems?**
Its answers were compared with a separate script on 834 public setups, and with standard Linux tools on real Linux systems. It also finds a real CVE in the old image and does not report it in the fixed one.

**Docker's setting says `tcp://:2375`. Is it open to the network?**
No. Without an address, Docker listens only on `127.0.0.1`. That is why LNX-009 also looks at the ports that are really open.

**What did a second reviewer find?**
An automatic reviewer found two ways in which an open Docker API could look safe, because `ssc` read Docker's options in the wrong order or from the wrong file. A tool can pass all its own tests and still be wrong, so another pair of eyes helps.

**What can this tool not tell you?**
Whether the system is secure. It checks 20 settings and does not look at firewalls, software updates or application bugs.

## Be honest about who did what

If someone asks, say that you wrote the brief, chose the scope and the safety rules, and started LNX-001, and that an AI assistant wrote most of the code. What makes the project yours in an interview is that you can explain it. A good way to get there is to choose one check each day, read its code and its test, change a value, and see which test fails.
