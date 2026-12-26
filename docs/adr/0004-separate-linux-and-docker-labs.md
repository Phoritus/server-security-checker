# Separate the Linux lab from the Docker lab

The Linux lab containers must run as root because they stand in for whole servers, so a Docker scan would report them even when hardened. We split the lab into four Compose projects and use `--project` to choose what a Docker scan covers. Docker scans run outside the lab, because running them in a container would need a working Docker socket mount. The cost is that reproducing the lab needs uv as well as Docker.

**Decided by**: suggested by Claude, accepted by the project owner.

## Consequences

- The README must say why the Linux containers run as root, so leaving them out of the Docker scan does not look like hiding a Finding.
