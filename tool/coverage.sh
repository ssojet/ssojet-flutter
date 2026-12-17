#!/bin/sh
# Prints line coverage of lib/ from coverage/lcov.info and fails below $1 %.
set -eu
min="${1:-0}"
awk -F'[:,]' -v min="$min" '
  /^SF:/ { file = $2 }
  /^LF:/ { lf[file] = $2; total += $2 }
  /^LH:/ { lh[file] = $2; hit += $2 }
  END {
    for (f in lf) printf "%6.1f%%  %s\n", (lf[f] ? 100 * lh[f] / lf[f] : 100), f
    pct = total ? 100 * hit / total : 0
    printf "TOTAL %d/%d lines = %.2f%%\n", hit, total, pct
    if (pct < min) { printf "coverage %.2f%% is below %s%%\n", pct, min; exit 1 }
  }' coverage/lcov.info
