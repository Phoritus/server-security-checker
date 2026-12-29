# Check reference

Each check gives one result for each target: `PASS`, `FAIL` or `SKIPPED`. The severity levels are this project's own judgement, not an official score.

If a search is only partly complete, a problem that was found is still a `FAIL`. If nothing was found, the result is `SKIPPED`, never `PASS`.

## Linux checks

For LNX-001 to LNX-003, `ssc` asks the SSH server for its real settings with `sshd -T`, which needs root. Without root, it reads the configuration files, and the evidence says so. If no SSH server is installed, these checks are skipped. **Limit:** `Match` blocks, which change settings for some users or addresses, are not checked.

### LNX-001: SSH allows direct root login (HIGH or LOW)

- **Why it matters:** root can do anything, and every attacker knows its name.
- **Fails:** `PermitRootLogin` is `yes` (HIGH), or is `prohibit-password`, `without-password` or `forced-commands-only` (LOW).
- **Passes:** the value is `no`.

### LNX-002: SSH allows password authentication (MEDIUM)

- **Why it matters:** attackers can guess passwords, but not keys.
- **Fails:** `PasswordAuthentication` is `yes`, or both `KbdInteractiveAuthentication` and `UsePAM` are `yes`. The second pair is another way to log in with a password.
- **Limit:** `AuthenticationMethods` can require a key as well as a password. The check does not read it.

### LNX-003: SSH allows empty passwords (HIGH)

- **Why it matters:** an account with an empty password is open to anyone who knows its name.
- **Fails:** `PermitEmptyPasswords` is `yes`. It is HIGH and not CRITICAL, because it is only useful to an attacker if an account really has an empty password.

### LNX-004: An account other than root has UID 0 (CRITICAL)

- **Why it matters:** Linux recognises root by the number 0, not by the name. A second account with that number is a second root.
- **Fails:** any other name in `/etc/passwd` has user ID 0.
- **Limit:** accounts from a central service, such as LDAP, are not checked.

### LNX-005: `/etc/shadow` permissions are too open (HIGH)

- **Why it matters:** this file holds the scrambled form of every password.
- **Passes:** root owns the file, other users have no access, and the group cannot write. Only the groups `root` and `shadow` may read it.
- **Limit:** access control lists (ACLs) are not checked.

### LNX-006: World-writable files exist in `/etc` (HIGH)

- **Why it matters:** `/etc` controls the system. If any user can write there, any user can change how the system works.
- **Fails:** any user can write to a file or folder in `/etc`. The evidence lists the first 20 paths and the total. Symbolic links are ignored.
- **Limit:** access control lists (ACLs) are not checked.

### LNX-007: Services listen on all network interfaces (MEDIUM)

- **Why it matters:** each service that can be reached from the network is another way in.
- **Fails:** a TCP or UDP port listens on `0.0.0.0` or `[::]` and is not accepted with `--allow-port`.
- **Shown without a failure:** accepted ports, and services on one specific address.
- **Limits:** that specific address could be public. Firewall rules are not read. UDP has no listening state, so a UDP client can appear for a moment.

### LNX-008: An account has an empty password (HIGH or CRITICAL)

- **Why it matters:** anyone who knows the name of the account may be able to become that user.
- **Fails:** the password field of an account is empty in `/etc/passwd` or `/etc/shadow`. It is CRITICAL if the account has user ID 0, like root. A locked account (`!` or `*`) passes.
- **Needs root**, because only root may read `/etc/shadow`. Without it the check is skipped. `ssc` never keeps or shows any password data.
- **Limit:** other settings, such as `nullok` in PAM, decide whether the empty password really opens a login. They are not read.

### LNX-009: Docker API accepts anyone from the network (CRITICAL)

- **Why it matters:** whoever can use the Docker API controls the whole system.
- **Fails:** a running `dockerd` offers its API on a TCP port without `tlsverify`, and that port is open on an address other than `127.0.0.1`. `ssc` reads the options of the program, `daemon.json` and the list of open ports. If the settings of the daemon cannot be read, the result is `SKIPPED`.
- **Shown without a failure:** an unprotected port that only this system can reach.
- **Limits:** firewall rules are not read. A port that `systemd` opens for Docker with `fd://` is not found, and neither are the APIs of other container tools. If someone changes `daemon.json` and does not restart Docker, `ssc` reads the new file and not the settings in use. A rootless daemon that keeps its settings outside `~/.config/docker` is not understood. Ports are compared by number, so another program on the same port number at another address could cause a false alarm.

## Docker checks

`ssc` reads settings with `docker inspect`. It keeps the names of environment variables and never their values. If Docker does not report a setting, the check is skipped.

### DKR-001: Container runs as root (MEDIUM)

- **Why it matters:** an attacker who takes over the program is root inside the container, which makes it easier to break out.
- **Fails:** the configured user is empty, `root` or `0`, with or without a group.
- **Limits:** another name could still be root inside the image. Some images start as root and then change to a safer user, but they still fail.

### DKR-002: Container runs in privileged mode (CRITICAL)

- **Why it matters:** it switches off most of the walls between the container and the host. A privileged container already has every capability, so DKR-006 does not repeat the finding.

### DKR-003: Docker socket is mounted inside a container (CRITICAL)

- **Why it matters:** whoever can reach the socket controls Docker, and can start a container with full access to the host.
- **Fails:** `docker.sock` from `/run` or `/var/run` is mounted, or a folder above it is. Sockets of rootless Docker count too. Read-only mounts also fail, because commands still pass through them.
- **Limit:** a socket in an unusual place is found only if it is mounted at the usual place.

### DKR-004: Container uses the host network (MEDIUM)

- **Why it matters:** the container can reach services that the host offers only to itself.

### DKR-005: Port is published on all interfaces (MEDIUM)

- **Why it matters:** anyone on a connected network can reach the port, and Docker can let traffic past a host firewall.
- **Fails:** a published port has no address, or has `0.0.0.0` or `::`.
- **Shown without a failure:** ports that are published on one address, such as `127.0.0.1`.

### DKR-006: Risky Linux capabilities are added (HIGH)

- **Why it matters:** capabilities are pieces of root's power, and some are enough to control the host.
- **Fails:** `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, `NET_ADMIN` or `BPF` is added. Others are shown without a failure.

### DKR-007: Environment variables seem to hold a plain-text secret (MEDIUM)

- **Why it matters:** variables are easy to read with `docker inspect`, and often end up in logs.
- **Fails:** a variable with a value has a name that contains `PASSWORD`, `PASSWD`, `SECRET`, `API_KEY`, `APIKEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `ENCRYPTION_KEY`, `PRESHARED_KEY`, `APP_KEY` or `CREDENTIAL`, or has the whole word `TOKEN`, `PASS`, `PWD` or `PW`. An address that contains a password, such as `postgres://user:password@host`, also fails, whatever the name is. Names that end in `_FILE` and values such as `yes` and `false` are ignored.
- **Limits:** a secret with an unusual name, such as `NEO4J_AUTH`, is missed. A harmless setting such as `SECRET_PORT` is reported. [The real-world tests](real-world-tests.md) show how often this happens.

### DKR-008: No memory limit is set (LOW)

- **Why it matters:** one broken container can use all the memory and stop everything else.

### DKR-009: Container shares the process list of the host (HIGH)

- **Why it matters:** the container sees every program on the host. As root it can also stop them.
- **Fails:** the container uses `--pid host` or `pid: host`. Sharing the process list of another container is not a failure.

### DKR-010: Security filters of a container are switched off (MEDIUM)

- **Why it matters:** seccomp blocks dangerous requests to the kernel, and AppArmor protects sensitive files. Without them it is easier to break out.
- **Fails:** `seccomp=unconfined` or `apparmor=unconfined` is set.
- **Shown without a failure:** `label=disable`, which switches off SELinux separation. Docker adds it by itself to some containers, and it matters only on hosts that use SELinux.
- **Limits:** a custom profile that allows too much is not found. `systempaths=unconfined` is not checked. Privileged mode also switches filters off, and DKR-002 reports that.

### DKR-011: Sensitive host path is mounted inside a container (HIGH or MEDIUM)

- **Why it matters:** the path holds secrets or controls the host. A container that can write to it can take over the host.
- **Fails for any mount:** `/`, `/etc`, `/root`, `/home`, a user's home folder, `/proc`, `/var`, `/var/lib`, `/var/lib/docker`, `/etc/shadow`, `/etc/ssh`, `/etc/ssl/private`, folders with keys such as `.ssh` and `.aws`, and the control sockets of containerd, CRI-O and Podman.
- **Fails only for a writable mount:** `/dev`, `/usr`, library folders, anything in `/boot`, `/sys`, `/proc/sys` or a program folder such as `/usr/bin`, kernel modules, and the files for scheduled jobs, `sudo`, `systemd` and PAM.
- **Severity:** HIGH if a listed path is writable, MEDIUM if every one is read-only.
- **Limits:** other paths are not reported, such as `/etc/nginx` or a project folder, even if they hold a secret. One file in `/dev` is not reported, because Docker blocks devices that are not added with `--device`. DKR-003 reports the Docker socket. The folders `/` and `/var` fail both checks, because they hold secrets and the socket.
