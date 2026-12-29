#!/usr/bin/env bash
# Scan real images from real security cases and compare the results with lab/expected/.
# Needs Docker and uv. It downloads a few large images, so it is not part of lab/run.sh.
#
#   lab/real-linux.sh         Run everything and clean up
#   lab/real-linux.sh keep    The same, but leave the containers in place
#   lab/real-linux.sh clean   Only remove the containers and their images
set -euo pipefail
cd "$(dirname "$0")/.."

compose() { docker compose -f lab/compose.real-linux.yaml "$@" </dev/null; }
clean() { compose down --rmi local --volumes --timeout 1 >/dev/null 2>&1; }

if [ "${1:-}" = clean ]; then
    clean
    echo "The containers were removed."
    exit
fi

mkdir -p reports
if [ "${1:-}" != keep ]; then
    trap clean EXIT
fi
echo "Building and starting the containers"
if ! compose up --build --detach >reports/build-real-linux.log 2>&1; then
    tail -n 15 reports/build-real-linux.log
    exit 1
fi

# Docker waits before it opens an unprotected port
for case in docker-open docker-local docker-tls; do
    for _ in $(seq 60); do
        if compose logs "$case" 2>&1 | grep -q "API listen on"; then
            continue 2
        fi
        sleep 1
    done
    echo "The Docker daemon in $case did not start:"
    compose logs --tail 10 "$case"
    exit 1
done

failed=0
for case in alpine-3.5 alpine-3.21 docker-open docker-local docker-tls; do
    echo "Scanning $case"
    compose exec -T "$case" /opt/tool/ssc scan --host \
        >"reports/real-$case.json" 2>"reports/real-$case.log" || true
    uv run --quiet python lab/compare.py "lab/expected/real-$case.json" "reports/real-$case.json" ||
        failed=1
done
if [ "$failed" = 0 ]; then
    echo "Success: every scan matched."
else
    echo "Some scans did not match. See the lines marked DIFFERENT."
fi
exit "$failed"
