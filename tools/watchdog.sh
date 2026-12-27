#!/usr/bin/env bash
# Open one issue when the daily run is late or the checks on main fail. Close it once both are fine.
set -euo pipefail
LIMIT_HOURS=30
TITLE="Daily run needs attention"

if [ "$(jq -r .schedule_active status.json)" != "true" ]; then
  echo "Daily schedule is not active yet, nothing to watch."
  exit 0
fi

last=$(jq -r '.last_success // "1970-01-01T00:00:00Z"' status.json)
hours=$(( ($(date -u +%s) - $(date -u -d "$last" +%s)) / 3600 ))
ci=$(gh run list --workflow ci.yml --branch main --status completed --limit 1 --json conclusion,url --jq '.[0] // {}')
result=$(jq -r '.conclusion // "none"' <<<"$ci")

problems=""
if [ "$hours" -ge "$LIMIT_HOURS" ]; then
  problems+="- No successful run for $hours hours. The last one was $last."$'\n'
  problems+="- Errors in the last run: $(jq -c .errors status.json)"$'\n'
fi
if [[ "$result" =~ ^(failure|timed_out|startup_failure)$ ]]; then
  problems+="- Checks on main failed: $(jq -r .url <<<"$ci")"$'\n'
fi

issue=$(gh issue list --state open --search "in:title \"$TITLE\"" --json number,title --jq "map(select(.title == \"$TITLE\"))[0].number // empty")
if [ -n "$problems" ] && [ -z "$issue" ]; then
  gh issue create --title "$TITLE" --assignee "$OWNER" --body "$problems"$'\n'"See docs/daily-run.md for what to do."
elif [ -z "$problems" ] && [ -n "$issue" ]; then
  gh issue close "$issue" --comment "The daily run and the checks are fine again. Last success: $last."
else
  echo "hours since success: $hours, checks: $result, open issue: ${issue:-none}"
fi
