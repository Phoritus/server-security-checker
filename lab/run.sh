#!/usr/bin/env bash
# Build the lab, scan it, compare the results with lab/expected/, then remove the lab.
# Needs Docker and uv. Reports are written to reports/.
#
#   lab/run.sh          Run everything and clean up
#   lab/run.sh keep     The same, but leave the lab in place so you can explore it
#   lab/run.sh clean    Only remove the lab
set -euo pipefail
cd "$(dirname "$0")/.."

compose() { docker compose -f "lab/compose.$1.yaml" "${@:2}" </dev/null; }

clean() {
    compose linux down --rmi local --timeout 1 >/dev/null 2>&1 &
    compose vulnerable down --timeout 1 >/dev/null 2>&1 &
    compose hardened down --timeout 1 >/dev/null 2>&1 &
    compose never-start down >/dev/null 2>&1 &
    compose real-world down >/dev/null 2>&1 &
    wait
}

if [ "${1:-}" = clean ]; then
    clean
    echo "The lab was removed."
    exit
fi

failed=0

# scan NAME EXPECTED_EXIT_CODE COMMAND...
scan() {
    local name=$1 want=$2 got=0
    shift 2
    echo "Scanning $name"
    "$@" >"reports/$name.json" 2>"reports/$name.log" || got=$?
    if [ "$got" != "$want" ]; then
        echo "  DIFFERENT exit code: expected $want, got $got. The scan said:"
        sed 's/^/    /' "reports/$name.log"
        failed=1
    fi
    uv run --quiet python lab/compare.py "lab/expected/$name.json" "reports/$name.json" || failed=1
}

mkdir -p reports
if [ "${1:-}" != keep ]; then
    trap clean EXIT
fi
echo "Building the lab (the first time takes a few minutes)"
compose linux up --build --wait >reports/build-linux.log 2>&1 &
linux=$!
{
    compose vulnerable up --wait &&
        compose hardened up --wait &&
        compose never-start create && # Never "up": see the warnings in these two files
        compose real-world create
} >reports/build-docker.log 2>&1 &
docker_apps=$!
built=0
wait "$linux" || built=1
wait "$docker_apps" || built=1
if [ "$built" != 0 ]; then
    echo "The lab did not start. The end of each log in reports/:"
    tail -n 15 reports/build-linux.log reports/build-docker.log
    exit 1
fi

host_scan=(ssc scan --host --allow-port 22/tcp)
scan linux-vulnerable 1 compose linux exec -T vulnerable "${host_scan[@]}"
scan linux-hardened 0 compose linux exec -T hardened "${host_scan[@]}"

docker_scan=(uv run --quiet ssc scan --docker)
scan docker-vulnerable 1 "${docker_scan[@]}" --project ssc-lab-vulnerable
scan docker-hardened 0 "${docker_scan[@]}" --project ssc-lab-hardened
scan docker-never-start 1 "${docker_scan[@]}" --include-stopped --project ssc-lab-never-start
scan docker-real-world 1 "${docker_scan[@]}" --include-stopped --project ssc-lab-real-world

if [ "$failed" = 0 ]; then
    echo "Success: every scan matched."
else
    echo "Some scans did not match. See the lines marked DIFFERENT."
fi
exit "$failed"
