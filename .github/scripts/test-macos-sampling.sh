#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/macos-sampling.sh"

artifacts=$(mktemp -d)
trap 'rm -rf "$artifacts"' EXIT
anyprof=mock_recorder

mock_recorder() {
  local output=$5
  calls=$((calls + 1))
  case "$scenario:$calls" in
    timeout:*|recover:1|partial:1)
      if [[ $scenario == partial ]]; then echo 'burn_xctrace 20' > "$output"; fi
      echo 'Error: xctrace: xctrace record timed out without a trace' >&2
      return 1 ;;
    interrupt:*) echo 'Error: xctrace: received SIGINT' >&2; return 1 ;;
    denied:*) echo 'Error: xctrace: permission denied' >&2; return 1 ;;
    missing:*) echo 'unrelated 50' > "$output" ;;
    sparse:*) echo 'burn_xctrace 1' > "$output" ;;
    *) printf 'main;burn_xctrace 6\nburn_xctrace 4\n' > "$output" ;;
  esac
}

check_case() {
  local scenario=$1 expected_calls=$2 expected_status=$3 calls=0 status=0
  record_profile "$scenario" burn_xctrace 10 -d 1s || status=$?
  if [[ $calls != "$expected_calls" || $status != "$expected_status" ]]; then
    echo "$scenario returned $status after $calls attempts" >&2
    exit 1
  fi
}

check_case ok 1 0
check_case recover 2 0
check_case timeout 2 1
check_case interrupt 1 1
check_case denied 1 1
check_case partial 1 1
check_case missing 1 1
check_case sparse 1 1
