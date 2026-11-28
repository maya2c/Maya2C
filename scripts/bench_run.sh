#!/usr/bin/env bash
# Runs one benchmark command and keeps its raw output beside the record the
# Production Standing Orders require of every performance number: git commit,
# runner hardware, OS, kernel and the exact command.
#
#   bash scripts/bench_run.sh OUT_DIR NAME -- COMMAND [ARGS...]
#
# Writes, under OUT_DIR:
#   NAME.log     the record, the command's stdout, its stderr, then its exit
#                code and wall time. This is the file to quote from.
#   NAME.stdout  stdout alone, unmodified, for parsers (`cargo xtask
#                bench-gate` reads this one).
#   NAME.stderr  stderr alone (cargo's build output, warnings, panics).
# and appends the record to $GITHUB_STEP_SUMMARY when it is set. Exits with
# the command's exit code.
#
# The record is written by the machine that ran the command, so a figure
# copied out of a CI artifact or a local run carries the same header. The
# workflows under .github/workflows/ call this; it also runs as is on a dev
# box (Linux, or Git Bash, where lscpu and /proc are absent and say so).
set -uo pipefail

if [ "$#" -lt 4 ] || [ "$3" != "--" ]; then
  echo "usage: bash scripts/bench_run.sh OUT_DIR NAME -- COMMAND [ARGS...]" >&2
  exit 2
fi
out=$1
name=$2
shift 3
mkdir -p "$out"

missing() { [ -n "$1" ] && printf '%s' "$1" || printf 'MISSING'; }

commit=$(git rev-parse --verify -q HEAD 2>/dev/null)
dirty=$(git status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')
cpu=$(lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p' | head -n 1)
threads=$(lscpu 2>/dev/null | sed -n 's/^Thread(s) per core:[[:space:]]*//p' | head -n 1)
l3=$(lscpu 2>/dev/null | sed -n 's/^L3 cache:[[:space:]]*//p' | head -n 1)
cores=$(nproc 2>/dev/null)
mem=$(awk '/^MemTotal:/ { printf "%.1f GiB", $2 / 1048576 }' /proc/meminfo 2>/dev/null)
# shellcheck source=/dev/null
os=$( (. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}") )
kernel=$(uname -srm 2>/dev/null)
disk=$(df -h . 2>/dev/null | awk 'NR == 2 { print $1 ", " $2 " total, " $4 " free" }')
rustc_v=$(rustc --version 2>/dev/null)
printf -v cmd '%q ' "$@"
cmd=${cmd% }

# Where the figure came from decides how far it can be trusted. GitHub sets
# RUNNER_ENVIRONMENT to github-hosted or self-hosted on every runner.
case "${RUNNER_ENVIRONMENT:-}" in
  github-hosted)
    where="GitHub-hosted runner ${RUNNER_NAME:-}, image ${ImageOS:-?} ${ImageVersion:-?}"
    caveat="SHARED HOSTED RUNNER, NOT A DEDICATED BENCH MACHINE. This is a VM on hardware other tenants share; its CPU model, clock and neighbours can differ from one run to the next. Figures from two runs are not a regression comparison, and none of them is a network or multi-machine figure." ;;
  self-hosted)
    where="self-hosted runner ${RUNNER_NAME:-}"
    caveat="Self-hosted runner: comparable with its own history only if nothing else ran on it during this run." ;;
  *)
    where="local run on $(hostname 2>/dev/null)"
    caveat="Local run: whatever else was running on this machine is in these figures." ;;
esac

run_url=""
if [ -n "${GITHUB_RUN_ID:-}" ]; then
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID} (attempt ${GITHUB_RUN_ATTEMPT:-1})"
fi

# Build-affecting environment, named so a figure says which profile made it.
# A whitelist, so nothing secret-shaped can reach the log.
build_env=$(env | grep -E '^(CARGO_PROFILE_[A-Z_]+|CARGO_BUILD_JOBS|CARGO_INCREMENTAL|RUSTFLAGS|MAYA2C_BIN_DIR|MAYA_SCHEDULE_CASES)=' | sort | tr '\n' ' ')

record=$(cat <<EOF
### bench record: ${name}

- **${caveat}**
- commit: $(missing "$commit")$( [ "${dirty:-0}" != 0 ] && printf ' (+%s modified tracked files)' "$dirty")
- where: ${where}
- run: $(missing "$run_url")
- cpu: $(missing "$cpu"); logical CPUs (nproc): $(missing "$cores"); threads per core: $(missing "$threads"); L3: $(missing "$l3")
- memory: $(missing "$mem")
- disk (working directory): $(missing "$disk")
- os: $(missing "$os")
- kernel: $(missing "$kernel")
- toolchain: $(missing "$rustc_v")
- build environment: $(missing "$build_env")
- started (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
- command: \`${cmd}\`
EOF
)

printf '%s\n\n' "$record"

# Both streams reach the job log as they are written, and each is kept in its
# own file. Pipes rather than process substitution: a pipeline is finished
# when it returns, so the files are complete before the log is assembled.
# With pipefail, the status is the command's unless a tee itself failed.
start=$(date +%s)
( set -o pipefail; "$@" 2>&1 1>&3 3>&- | tee "$out/$name.stderr" 1>&2 ) 3>&1 \
  | tee "$out/$name.stdout"
code=$?
secs=$(( $(date +%s) - start ))

{
  printf '%s\n\n--- stdout ---\n' "$record"
  cat "$out/$name.stdout"
  printf -- '--- stderr ---\n'
  cat "$out/$name.stderr"
  printf -- '--- end ---\nexit code: %s\nwall time: %s s\n' "$code" "$secs"
} > "$out/$name.log"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '%s\n- exit code: %s, wall time: %s s\n\n' "$record" "$code" "$secs" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$code"
