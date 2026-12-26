# Run ssc inside the lab containers

`ssc scan --host` always means the current Linux system. To scan the lab, we install `ssc` in the lab images and run it with `docker compose exec`, instead of adding a feature that reads other containers from outside. The lab then runs the same code path as a real server, and the tool needs no remote-scan feature. The cost is having Python in the lab images.

**Decided by**: suggested by Claude, accepted by the project owner. The owner required the README to state that a container is not a full server.
