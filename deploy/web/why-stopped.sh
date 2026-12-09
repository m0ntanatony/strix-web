#!/bin/sh
# Why did each scan stop?
#
# Reads back only what the engine itself wrote -- the run record, the coverage
# document's exit reason, and the stop markers in the child's log -- so what it
# prints is evidence, not a guess. The web UI shows the same thing in a banner;
# this is for a deployment that has not been rebuilt yet, or for a run
# directory whose UI you do not have in front of you.
#
#   sh deploy/web/why-stopped.sh [data-dir]
#
# data-dir defaults to the compose deployment's: the directory holding
# strix_runs/ and .web/.

DATA="${1:-/opt/strix-web/data}"

if [ ! -d "$DATA/strix_runs" ]; then
  echo "No strix_runs/ under $DATA -- pass the data directory as the first argument." >&2
  exit 2
fi

read_run='
import json, sys
d = json.load(open(sys.argv[1]))
print("  status:", d.get("status"), "| ended:", d.get("end_time"))
u = d.get("llm_usage") or {}
print("  spent: $%.4f over %s requests" % (u.get("cost") or 0.0, u.get("requests")))
'

read_coverage='
import json, sys
c = json.load(open(sys.argv[1])).get("completeness") or {}
print("  exit_reason:", c.get("exit_reason") or "(none recorded)")
for caveat in c.get("caveats") or []:
    print("  caveat:", caveat)
'

markers="rate limit|budget reached|exhausted recovery|without calling finish_scan|Maximum turns|Traceback|Killed"

found=0
for run in "$DATA"/strix_runs/*/; do
  [ -d "$run" ] || continue
  found=$((found + 1))
  name=$(basename "$run")
  printf '\n=== %s\n' "$name"

  [ -f "$run/run.json" ] && python3 -c "$read_run" "$run/run.json"
  [ -f "$run/coverage.json" ] && python3 -c "$read_coverage" "$run/coverage.json"

  log="$DATA/.web/logs/$name.log"
  if [ -f "$log" ]; then
    grep -nE "$markers" "$log" | tail -5 | sed 's/^/  log: /'
  fi
done

[ "$found" -gt 0 ] || echo "No runs under $DATA/strix_runs."
exit 0
