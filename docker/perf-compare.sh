#!/usr/bin/env bash
# Run the production Folly executor microbenchmark in the Release builder.
set -euo pipefail
cd "$(dirname "$0")/.."
image="ssh-jump-builder:perf-folly-$$"
docker build -f docker/Dockerfile --target builder -t "$image" .
if [[ ${KEEP_ARTIFACTS:-0} == 1 ]]; then
    echo "Keeping $image"
else
    trap 'docker image rm "$image" >/dev/null || true' EXIT
fi
docker run --rm "$image" /build/build/ssh_jump_perf_bench \
    --tasks "${TASKS:-30000}" --work "${WORK:-200}" --rounds "${ROUNDS:-5}"
