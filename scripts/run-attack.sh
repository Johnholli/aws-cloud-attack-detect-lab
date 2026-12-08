#!/usr/bin/env bash
# Detonate one Stratus Red Team technique (or all lab techniques) and show what fired.
# Usage: scripts/run-attack.sh <technique-id|all|list>
set -euo pipefail
export AWS_REGION=us-east-1

TECHNIQUES=(
  aws.defense-evasion.cloudtrail-stop          # runbook 01
  aws.exfiltration.s3-backdoor-bucket-policy   # runbook 02
  aws.persistence.iam-backdoor-user            # runbook 03
  aws.persistence.iam-create-admin-user        # runbook 04
  aws.credential-access.ec2-steal-instance-credentials  # runbook 05 (GuardDuty, slowest)
)

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/../docs/results"
logfile="$here/../docs/results/attack-log.md"

detonate() {
  local t=$1 start
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo "=== $t  (start $start)"
  stratus warmup "$t"
  stratus detonate "$t"
  echo "Detonated. Waiting 90s for EventBridge + Lambda (GuardDuty findings can take 5 to 20 minutes)..."
  sleep 90
  "$here/check-detections.sh" "$start" || true
  echo "| $start | \`$t\` | see runbook | |" >> "$logfile"
  echo
  echo "Before cleanup: scripts/release-quarantine.sh  then: stratus cleanup $t"
}

case "${1:-}" in
  list) printf '%s\n' "${TECHNIQUES[@]}" ;;
  all)  for t in "${TECHNIQUES[@]}"; do detonate "$t"; done ;;
  aws.*) detonate "$1" ;;
  *) echo "usage: $0 <technique-id|all|list>"; exit 1 ;;
esac
