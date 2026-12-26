#!/usr/bin/env bash
# Run a command. If it fails, show the end of its output as an annotation,
# which anyone can read without logging in to GitHub.
set -o pipefail
log=$(mktemp)
"$@" 2>&1 | tee "$log"
code=$?
if [ "$code" -ne 0 ]; then
  # Errors first: with several jobs, they aren't always at the end.
  text=$( (grep -E -A 12 '^error|panicked at|FAILED|SUMMARY:' "$log" | head -n 80; echo ----; tail -n 30 "$log") | head -c 12000)
  text=${text//'%'/%25}
  text=${text//$'\r'/}
  text=${text//$'\n'/%0A}
  echo "::error title=$1 $2::$text"
fi
exit "$code"
