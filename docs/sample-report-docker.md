# Start with the 2 critical findings

Security report by ssc 1.1.0, 2026-12-29 04:51 UTC. Result: **11 findings, 88 passed, 0 skipped**.

| Severity | Findings |
|---|---|
| CRITICAL | 2 |
| HIGH | 3 |
| MEDIUM | 5 |
| LOW | 1 |

## Fix in this order

1. **CRITICAL** DKR-002: Container runs in privileged mode (1)
2. **CRITICAL** DKR-003: Docker socket is mounted inside a container (1)
3. **HIGH** DKR-006: Risky Linux capabilities are added (1)
4. **HIGH** DKR-009: Container shares the process list of the host (1)
5. **HIGH** DKR-011: Sensitive host path is mounted inside a container (1)
6. **MEDIUM** DKR-001: Container runs as root (1)
7. **MEDIUM** DKR-004: Container uses the host network (1)
8. **MEDIUM** DKR-005: Port is published on all interfaces (1)
9. **MEDIUM** DKR-007: Environment variables seem to hold a plain-text secret (1)
10. **MEDIUM** DKR-010: Security filters of a container are switched off (1)
11. **LOW** DKR-008: No memory limit is set (1)

## Details

### CRITICAL: Container runs in privileged mode (DKR-002)

**Why it matters:** Privileged mode switches off most of the walls between a container and its host. Root in the container can easily take control of the host.

**How to fix it:** Remove '--privileged' or 'privileged: true'. If the program needs one special right, add only that capability or device.

**Where it was found:**

- **ssc-lab-never-start-privileged-1 (created)**
  - Privileged mode is on.

[Read more](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)

### CRITICAL: Docker socket is mounted inside a container (DKR-003)

**Why it matters:** The Docker socket is the control panel for Docker. A program that can reach it can start a new container with full access to the host. A read-only mount does not help, because commands can still be sent through it.

**How to fix it:** Remove the mount. If the program must talk to Docker, put a proxy between them that allows only the requests it needs.

**Where it was found:**

- **ssc-lab-never-start-docker-socket-1 (created)**
  - The Docker socket is mounted at /var/run/docker.sock

[Read more](https://docs.docker.com/engine/security/#docker-daemon-attack-surface)

### HIGH: Risky Linux capabilities are added (DKR-006)

**Why it matters:** Capabilities are pieces of root's power. Some of them are enough to control the host or to watch other programs.

**How to fix it:** Remove the capability from '--cap-add' or 'cap\_add:'. If the program fails without it, look for a narrower one.

**Where it was found:**

- **ssc-lab-never-start-risky-capability-1 (created)**
  - Risky capabilities added: SYS\_ADMIN

[Read more](https://man7.org/linux/man-pages/man7/capabilities.7.html)

### HIGH: Container shares the process list of the host (DKR-009)

**Why it matters:** The container can see every program on the host. As root it can also stop them, and with a little more power it can read their memory and passwords.

**How to fix it:** Remove '--pid host' or 'pid: host'. Monitoring tools may need it: run them as a normal user, and only on hosts where you accept the risk.

**Where it was found:**

- **ssc-lab-never-start-host-processes-1 (created)**
  - The container uses the process list of the host.

[Read more](https://docs.docker.com/engine/containers/run/#pid-settings---pid)

### HIGH: Sensitive host path is mounted inside a container (DKR-011)

**Why it matters:** The path holds secrets or controls the host. If the container can write to it, an attacker can take over the host, for example by adding a login key or a scheduled job. If it can only read, the attacker can still collect secrets.

**How to fix it:** Mount only the file or folder that the program needs, and add ':ro' if it only reads.

**Where it was found:**

- **ssc-lab-never-start-host-folder-1 (created)**
  - The host path /etc is mounted at /host-etc (writable)

[Read more](https://docs.docker.com/engine/storage/bind-mounts/)

### MEDIUM: Container runs as root (DKR-001)

**Why it matters:** If an attacker takes over the program in the container, they are root inside it. That makes it easier to change the container and to break out to the host.

**How to fix it:** Create a normal user in the image and select it with 'USER' in the Dockerfile, or set 'user:' in the Compose file.

**Where it was found:**

- **ssc-lab-vulnerable-app-1 (running)**
  - User: not set, which means root

[Read more](https://docs.docker.com/build/building/best-practices/#user)

### MEDIUM: Container uses the host network (DKR-004)

**Why it matters:** The container shares the network of the host. It can reach services that the host offers only to itself, and every port it opens is open on the host.

**How to fix it:** Remove '--network host' or 'network\_mode: host', and publish only the ports you need.

**Where it was found:**

- **ssc-lab-never-start-host-network-1 (created)**
  - Network mode: host

[Read more](https://docs.docker.com/engine/network/drivers/host/)

### MEDIUM: Port is published on all interfaces (DKR-005)

**Why it matters:** Anyone on a network that the host is connected to can reach the port. Docker's own firewall rules can let traffic in even when a host firewall such as ufw blocks it.

**How to fix it:** If only the host uses the port, publish it as '127.0.0.1:8080:80'. If only other containers use it, do not publish it.

**Where it was found:**

- **ssc-lab-never-start-public-port-1 (created)**
  - Published on all interfaces: 18080 to container port 8080/tcp

[Read more](https://docs.docker.com/engine/network/port-publishing/)

### MEDIUM: Environment variables seem to hold a plain-text secret (DKR-007)

**Why it matters:** Anyone who can inspect the container can read its variables, and programs often write them to logs.

**How to fix it:** Put the secret in a file with Docker or Compose secrets, and give the program the path. Many images support this with a variable that ends in \_FILE. Then change the secret.

**Where it was found:**

- **ssc-lab-vulnerable-app-1 (running)**
  - Variables with a value, which is not shown here: APP\_PASSWORD

[Read more](https://docs.docker.com/compose/how-tos/use-secrets/)

### MEDIUM: Security filters of a container are switched off (DKR-010)

**Why it matters:** Docker normally blocks dangerous requests to the kernel with seccomp, and access to sensitive files with AppArmor. Without them, a mistake in the program or the kernel is easier to use to break out.

**How to fix it:** Remove 'seccomp=unconfined' and 'apparmor=unconfined' from '--security-opt' or 'security\_opt:'. If the program needs a blocked request, write a profile that allows only that one.

**Where it was found:**

- **ssc-lab-never-start-no-filters-1 (created)**
  - seccomp is switched off.
  - AppArmor is switched off.

[Read more](https://docs.docker.com/engine/security/seccomp/)

### LOW: No memory limit is set (DKR-008)

**Why it matters:** One broken or attacked container can use all the memory, and stop everything else on the host.

**How to fix it:** Set a limit with '--memory' or 'mem\_limit:', based on what the program needs.

**Where it was found:**

- **ssc-lab-vulnerable-app-1 (running)**
  - The container has no memory limit.

[Read more](https://docs.docker.com/engine/containers/resource_constraints/)

## Passed

A pass means that this problem was not found.

- **DKR-002** Container runs in privileged mode: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-004** Container uses the host network: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-vulnerable-app-1 (running)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-public-port-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-host-folder-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-host-processes-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-risky-capability-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-privileged-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-docker-socket-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-004** Container uses the host network: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-no-filters-1 (created)
- **DKR-001** Container runs as root: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-002** Container runs in privileged mode: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-003** Docker socket is mounted inside a container: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-005** Port is published on all interfaces: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-006** Risky Linux capabilities are added: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-007** Environment variables seem to hold a plain-text secret: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-008** No memory limit is set: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-009** Container shares the process list of the host: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-010** Security filters of a container are switched off: not found on ssc-lab-never-start-host-network-1 (created)
- **DKR-011** Sensitive host path is mounted inside a container: not found on ssc-lab-never-start-host-network-1 (created)

---

The severity levels are this project's own judgement, not an official score. The report covers only the checks listed here, so a clean result does not prove that a system is secure.
