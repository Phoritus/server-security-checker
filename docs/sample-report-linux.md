# Start with the 2 critical findings

Security report by ssc 1.1.0, 2026-12-29 04:51 UTC. Result: **9 findings, 0 passed, 0 skipped**.

| Severity | Findings |
|---|---|
| CRITICAL | 2 |
| HIGH | 5 |
| MEDIUM | 2 |
| LOW | 0 |

## Fix in this order

1. **CRITICAL** LNX-004: An account other than root has UID 0 (1)
2. **CRITICAL** LNX-009: Docker API accepts anyone from the network (1)
3. **HIGH** LNX-001: SSH allows direct root login (1)
4. **HIGH** LNX-003: SSH allows empty passwords (1)
5. **HIGH** LNX-005: /etc/shadow permissions are too open (1)
6. **HIGH** LNX-006: World-writable files exist in /etc (1)
7. **HIGH** LNX-008: An account has an empty password (1)
8. **MEDIUM** LNX-002: SSH allows password authentication (1)
9. **MEDIUM** LNX-007: Services listen on all network interfaces (1)

## Details

### CRITICAL: An account other than root has UID 0 (LNX-004)

**Why it matters:** Linux decides who is root by the number 0, not by the name. Another account with UID 0 has full control of the system and is a common way to hide a back door.

**How to fix it:** Find out who created the account and why. If it is not needed, remove it. If it is, give it its own UID and let it use sudo.

**Where it was found:**

- **host**
  - Account with UID 0: backdoor

[Read more](https://man7.org/linux/man-pages/man5/passwd.5.html)

### CRITICAL: Docker API accepts anyone from the network (LNX-009)

**Why it matters:** Whoever can use the Docker API can start a container with full access to this system. Attackers search the internet for open Docker ports and take over servers this way.

**How to fix it:** Remove the 'tcp://' address from the '-H' option of dockerd or from 'hosts' in /etc/docker/daemon.json, then restart Docker. To manage Docker from another computer, use 'docker context' with SSH, or require certificates with '--tlsverify'.

**Where it was found:**

- **host**
  - The Docker API can be reached on 2375/tcp and does not ask who is calling.

[Read more](https://docs.docker.com/engine/security/protect-access/)

### HIGH: SSH allows direct root login (LNX-001)

**Why it matters:** Root can do anything on the system, and every attacker knows the username. Direct root logins also hide which person made a change.

**How to fix it:** First make sure a named user can log in and use sudo. Then set 'PermitRootLogin no' in the SSH server configuration and reload the SSH service.

**Where it was found:**

- **host**
  - PermitRootLogin is yes (from sshd -T)

[Read more](https://man.openbsd.org/sshd_config#PermitRootLogin)

### HIGH: SSH allows empty passwords (LNX-003)

**Why it matters:** If any account has an empty password, anyone who knows its name can log in to it.

**How to fix it:** Set 'PermitEmptyPasswords no' in the SSH server configuration and reload the SSH service. Then give a password to any account without one, or lock it.

**Where it was found:**

- **host**
  - PermitEmptyPasswords is yes (from sshd -T)

[Read more](https://man.openbsd.org/sshd_config#PermitEmptyPasswords)

### HIGH: /etc/shadow permissions are too open (LNX-005)

**Why it matters:** /etc/shadow holds the scrambled form of every password. Anyone who can read it can try to work out the passwords on their own computer. Anyone who can change it can set a new root password.

**How to fix it:** Run 'chown root:shadow /etc/shadow' and 'chmod 640 /etc/shadow' as root. If the system has no shadow group, use 'root:root' and 'chmod 600'.

**Where it was found:**

- **host**
  - /etc/shadow has mode 0644, owner UID 0, group shadow.
  - Other users have access.

[Read more](https://man7.org/linux/man-pages/man5/shadow.5.html)

### HIGH: World-writable files exist in /etc (LNX-006)

**Why it matters:** /etc controls how the system works. If any user can write there, any user or hacked program can change that behaviour, and may be able to become root.

**How to fix it:** Check what each path is for, then remove write access for other users with 'chmod o-w &lt;path&gt;'.

**Where it was found:**

- **host**
  - Paths that any user can write to: 1
  - /etc/lab-app.conf

[Read more](https://man7.org/linux/man-pages/man1/chmod.1.html)

### HIGH: An account has an empty password (LNX-008)

**Why it matters:** Anyone who knows the name of the account may be able to become that user without a password. If the account is root, that gives full control of the system.

**How to fix it:** Lock the account with 'sudo passwd -l NAME', or give it a password with 'sudo passwd NAME'. In a container image, use a newer version of the base image.

**Where it was found:**

- **host**
  - Account with an empty password: guest

[Read more](https://man7.org/linux/man-pages/man5/shadow.5.html)

### MEDIUM: SSH allows password authentication (LNX-002)

**Why it matters:** Attackers try huge lists of common and leaked passwords against SSH servers. A key cannot be guessed that way.

**How to fix it:** First make sure every user can log in with an SSH key. Then set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no' in the SSH server configuration and reload the SSH service.

**Where it was found:**

- **host**
  - PasswordAuthentication is yes (from sshd -T)
  - KbdInteractiveAuthentication is no (from sshd -T)
  - UsePAM is yes (from sshd -T)

[Read more](https://man.openbsd.org/sshd_config#PasswordAuthentication)

### MEDIUM: Services listen on all network interfaces (LNX-007)

**Why it matters:** A service that listens on all interfaces can be reached from every network the system is connected to. Each one is another way in for an attacker.

**How to fix it:** Run 'sudo ss -tulpn' to see which program uses each port. Stop it if it is not needed, or set it to listen on 127.0.0.1 if only this system uses it. If a port is open on purpose, protect it with a firewall and accept it with '--allow-port'.

**Where it was found:**

- **host**
  - Listening on all interfaces: 22/tcp, 2375/tcp, 8080/tcp

[Read more](https://man7.org/linux/man-pages/man8/ss.8.html)

---

The severity levels are this project's own judgement, not an official score. The report covers only the checks listed here, so a clean result does not prove that a system is secure.
