# Show dangerous Docker settings with never-started containers

DKR-002 to DKR-006 need privileged mode, a Docker socket mount, host networking, a port published on all interfaces and risky capabilities. Running any of these would put the machine at risk, and the public port would break the lab isolation rule. We create the containers but never start them: `docker inspect` still reports the settings, so the Results come from a real scan.

**Decided by**: suggested by Claude, accepted by the project owner. The owner approved the Docker socket mount and set the conditions below. DKR-006 was added later, also suggested by Claude and accepted under the same conditions. The owner also decided that scans cover only running containers unless `--include-stopped` is given.

## Considered Options

- Saved `docker inspect` fixtures only, as first planned. Safest, but these Checks would never appear in a real scan.
- Running the dangerous containers. Rejected as unsafe.

## Consequences

- The containers live in a separate Compose file, one per risky setting, with a minimal image, the command `true` and `restart: "no"`. If someone starts one by hand, it exits at once.
- The file and the README carry a warning and a cleanup command.
- Ports must be read from `HostConfig.PortBindings`, because a container that never started has no active ports. Running containers need their active ports read too.
- The file has its own Compose project name, so cleanup and `--project` can select only these containers.
