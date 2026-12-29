#!/usr/bin/env bash
# Run on disposable GitHub macOS runners only. Keep profile validation
# outside the retry loop so a missing symbol can never turn into a pass.
set -euo pipefail

record_profile() {
  local label=$1 symbol=$2 minimum=$3
  shift 3
  local attempt profile log status
  for attempt in 1 2; do
    profile="$artifacts/$label-$attempt.collapsed"
    log="$artifacts/$label-$attempt.log"
    echo "Recording $label (attempt $attempt)"
    if "$anyprof" rec -f collapsed -o "$profile" "$@" >"$log" 2>&1; then
      cat "$log"
      break
    else
      status=$?
      cat "$log" >&2
      if [[ $attempt != 1 || $status != 1 || -e "$profile" ]] ||
         ! grep -Eq '^Error: .*xctrace record timed out without a trace' "$log"; then
        return "$status"
      fi
      echo "Instruments timed out without a trace. Retrying $label once."
    fi
  done
  awk -v symbol="$symbol" -v minimum="$minimum" '
    index($0, symbol) && $NF ~ /^[0-9]+$/ { hits += $NF }
    END {
      printf "%s: %d matching samples (minimum %d)\n", symbol, hits, minimum
      if (hits < minimum) exit 1
    }
  ' "$profile"
}

stop_burn() {
  if [[ -n ${burn_pid:-} ]]; then
    kill "$burn_pid" 2>/dev/null || true
    wait "$burn_pid" 2>/dev/null || true
    burn_pid=
  fi
}

main() {
  [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == macOS ]] || {
    echo "This check changes signing policy on a disposable macOS runner." >&2
    exit 1
  }
  anyprof=./target/debug/anyprof
  artifacts="$RUNNER_TEMP/nonroot-sampling"
  mkdir -p "$artifacts"
  local work
  work=$(mktemp -d "$RUNNER_TEMP/burn.XXXXXXXX")
  {
    sw_vers
    uname -m
    xcodebuild -version
    xcrun --find xctrace
  } | tee "$artifacts/tools.log"

  cat > "$work/burn.cpp" <<'CPP'
#include <cstdint>
#include <cstdio>
__attribute__((noinline)) uint64_t burn_xctrace(uint64_t x) {
    for (int i = 0; i < 4096; ++i) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        asm volatile("" : "+r"(x));
    }
    return x;
}
int main() {
    volatile uint64_t sink = burn_xctrace(1);
    std::puts("ready");
    std::fflush(stdout);
    while (true) { sink = burn_xctrace(sink); }
}
CPP
  clang++ -std=c++17 -O1 -g -fno-omit-frame-pointer -o "$work/burn" "$work/burn.cpp"
  "$work/burn" > "$work/ready" &
  burn_pid=$!
  trap stop_burn EXIT
  local deadline=$((SECONDS + 10))
  until grep -qx ready "$work/ready" 2>/dev/null; do
    if ! kill -0 "$burn_pid" 2>/dev/null || (( SECONDS >= deadline )); then
      echo "C++ fixture never entered burn_xctrace" >&2
      exit 1
    fi
    sleep 0.05
  done
  ps -p "$burn_pid" -o pid,etime,state,comm > "$artifacts/target.log"

  # Apple Silicon guest VMs lack the PMU required by Time Profiler.
  if [[ $(uname -m) == arm64 && $(sysctl -n kern.hv_vmm_present 2>/dev/null || echo 0) == 1 ]]; then
    echo "Skipping the Time Profiler PMU check on an arm64 guest VM"
  else
    record_profile xctrace burn_xctrace 10 -b xctrace -p "$burn_pid" -d 1s
    record_profile fallback burn_xctrace 3 -p "$burn_pid" -d 1s
  fi

  # Keep the signed Mach path independent of Instruments.
  sudo /usr/sbin/DevToolsSecurity -enable
  sudo security authorizationdb write system.privilege.taskport.debug allow
  sudo security authorizationdb write system.privilege.taskport allow
  "$anyprof" setup --yes --binary "$anyprof"
  codesign -dv --entitlements - "$anyprof"
  export ANYPROF_DISABLE_XCTRACE=1
  record_profile mach burn_xctrace 3 -p "$burn_pid" -d 1s
  stop_burn

  cat > "$work/spin.py" <<'PY'
def nonroot_spin():
    x = 0
    while True:
        x += 1
nonroot_spin()
PY
  codesign -dv "$PY314" || true
  record_profile python '[python] nonroot_spin' 1 -d 2s -- "$PY314" -S "$work/spin.py"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main
fi
