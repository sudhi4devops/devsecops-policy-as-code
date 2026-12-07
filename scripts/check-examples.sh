#!/usr/bin/env bash
# Every file in examples/good must pass; every file in examples/bad must be rejected.
set -uo pipefail

declare -A NS=( [tf]=terraform.azure [yaml]=kubernetes.workloads [Dockerfile]=docker.dockerfile )
status=0

namespace_for() {
  local f; f=$(basename "$1")
  if [[ "$f" == Dockerfile ]]; then echo "${NS[Dockerfile]}"; else echo "${NS[${f##*.}]}"; fi
}

for f in examples/good/*; do
  if conftest test "$f" -p policy -n "$(namespace_for "$f")" --no-color >/dev/null; then
    echo "PASS (expected): $f"
  else
    echo "FAIL (unexpected): $f"; conftest test "$f" -p policy -n "$(namespace_for "$f")" --no-color; status=1
  fi
done

for f in examples/bad/*; do
  if conftest test "$f" -p policy -n "$(namespace_for "$f")" --no-color >/dev/null; then
    echo "PASS (unexpected, policy missed it): $f"; status=1
  else
    echo "REJECTED (expected): $f"
  fi
done

exit $status
