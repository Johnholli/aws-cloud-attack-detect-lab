#!/usr/bin/env bash
# Show what the lab detected and fixed since a given time (default: last hour).
# Usage: scripts/check-detections.sh [ISO8601 start time]
set -uo pipefail
export AWS_REGION=us-east-1
since=${1:-$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-1H +%Y-%m-%dT%H:%M:%SZ)}
since_ms=$(( $(date -u -d "$since" +%s 2>/dev/null || date -u -j -f %Y-%m-%dT%H:%M:%SZ "$since" +%s) * 1000 ))
prefix=${LAB_PREFIX:-attack-detect-lab}

echo "--- Remediation Lambda log lines since $since"
for fn in reenable-cloudtrail s3-lockdown iam-quarantine revoke-role-sessions; do
  aws logs filter-log-events --log-group-name "/aws/lambda/$prefix-$fn" --start-time "$since_ms" \
    --filter-pattern '"action"' --query 'events[].message' --output text 2>/dev/null \
    | sed "s/^/[$fn] /" | head -20
done

echo "--- GuardDuty findings updated since $since"
det=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text 2>/dev/null)
if [[ -n "$det" && "$det" != "None" ]]; then
  ids=$(aws guardduty list-findings --detector-id "$det" \
    --finding-criteria "{\"Criterion\":{\"updatedAt\":{\"GreaterThanOrEqual\":$since_ms}}}" \
    --query 'FindingIds' --output text)
  if [[ -n "$ids" ]]; then
    # shellcheck disable=SC2086
    aws guardduty get-findings --detector-id "$det" --finding-ids $ids \
      --query 'Findings[].[Severity,Type,Title]' --output table
  else
    echo "(none yet: GuardDuty can take 5 to 20 minutes)"
  fi
fi

echo "--- Security Hub: new failed controls / findings since $since"
aws securityhub get-findings --max-items 15 --filters "{
  \"UpdatedAt\":[{\"Start\":\"$since\",\"End\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}],
  \"RecordState\":[{\"Value\":\"ACTIVE\",\"Comparison\":\"EQUALS\"}],
  \"SeverityLabel\":[{\"Value\":\"HIGH\",\"Comparison\":\"EQUALS\"},{\"Value\":\"CRITICAL\",\"Comparison\":\"EQUALS\"}]}" \
  --query 'Findings[].[Severity.Label,Title]' --output table 2>/dev/null || echo "(Security Hub disabled)"
