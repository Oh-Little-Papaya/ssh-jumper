#!/usr/bin/env bash
# Build and benchmark on a single Linux runner. No remote targets.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
export PYTHONDONTWRITEBYTECODE=1
action=${1:-compare}
out=${PERF_RESULTS:-"$PWD/perf-results"}
mkdir -p "$out"
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/ssh-jump-perf.XXXXXXXX")
cleanup() {
    if [[ -e "$work/base/.git" ]]; then
        git worktree remove --force "$work/base"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

build_variant() {
    local source=$1 version=$2 mode=$3 folly=OFF dest
    dest="$work/$version-$mode"
    local targets=(ssh_jump_server ssh_jump_agent ssh_jump_cluster_admin_tool ssh_jump_perf_bench)
    if [[ "$mode" == folly ]]; then folly=ON; fi
    if [[ "$version-$mode" == current-std ]]; then targets+=(ssh_jump_load); fi
    cmake -S "$source" -B "$dest" -G Ninja -DCMAKE_BUILD_TYPE:STRING=Release \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
        -DBUILD_TESTING=ON -DBUILD_BENCHMARKS=ON -DENABLE_FOLLY="$folly"
    grep -qx 'CMAKE_BUILD_TYPE:STRING=Release' "$dest/CMakeCache.txt"
    if [[ "$mode" == folly ]]; then
        grep -q -- '-DSSHJUMP_USE_FOLLY' "$dest/compile_commands.json"
    elif grep -q -- '-DSSHJUMP_USE_FOLLY' "$dest/compile_commands.json"; then
        echo "Unexpected Folly in standard build" >&2
        exit 1
    fi
    cmake --build "$dest" --parallel 2 --target "${targets[@]}"
}

measure() {
    local variant=$1
    shift
    python3 -u tests/perf/benchmark.py --build "$work/$variant" \
        --driver "$work/current-std/ssh_jump_load" --mode "${variant##*-}" \
        --output "$out/$variant.json" "$@"
}

git rev-parse HEAD > "$out/revision.txt"
uname -sm >> "$out/revision.txt"
lscpu >> "$out/revision.txt"
c++ --version >> "$out/revision.txt"
if [[ "$action" == compare ]]; then
    python3 -m unittest discover -s tests/perf
    git rev-parse HEAD^1 > "$out/parent.txt"
    git worktree add --detach "$work/base" HEAD^1
elif [[ "$action" != soak ]]; then
    echo "Usage: run.sh compare | soak SECONDS" >&2
    exit 2
fi
for mode in std folly; do
    build_variant "$PWD" current "$mode"
    if [[ "$action" == compare ]]; then
        build_variant "$work/base" parent "$mode"
    fi
done

failed=0
if [[ "$action" == compare ]]; then
    python3 tests/perf/micro.py "$work"
    # Alternate the order of the two revisions. No concurrent measurements.
    for variant in parent-std current-std current-folly parent-folly; do
        echo "Measuring $variant"
        measure "$variant" --micro-json "$work/$variant.json" || failed=1
    done
    if [[ "$failed" == 0 ]]; then
        python3 tests/perf/report.py "$out" || failed=1
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" && -f "$out/summary.md" ]]; then
            cat "$out/summary.md" >> "$GITHUB_STEP_SUMMARY"
        fi
    fi
else
    # The soak checks liveness, not comparative throughput. Run both for the full duration.
    duration=${2:?provide the soak duration in seconds}
    measure current-std --levels 100 --soak-only --seconds "$duration" &
    standard=$!
    measure current-folly --levels 100 --soak-only --seconds "$duration" &
    folly=$!
    wait "$standard" || failed=1
    wait "$folly" || failed=1
fi
exit "$failed"
