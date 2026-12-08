#!/usr/bin/env bash
# Run a local script on the lab host through SSM Run Command (no SSH, no open ports).
# Usage: scripts/linux/run-on-host.sh scripts/linux/lynis-audit.sh
set -euo pipefail
export AWS_REGION=us-east-1
script=${1:?usage: $0 <script>}
here=$(cd "$(dirname "$0")/../.." && pwd)
instance=$(terraform -chdir="$here/terraform" output -raw instance_id)
b64=$(base64 < "$script" | tr -d '\n')

params=$(jq -nc --arg c "echo $b64 | base64 -d > /tmp/lab-task.sh && sudo bash /tmp/lab-task.sh" \
  '{commands: [$c], executionTimeout: ["1800"]}')
cmd=$(aws ssm send-command --instance-ids "$instance" --document-name AWS-RunShellScript \
  --comment "lab: $(basename "$script")" --parameters "$params" --query Command.CommandId --output text)
echo "SSM command $cmd sent to $instance; waiting..."

for _ in $(seq 1 180); do
  status=$(aws ssm get-command-invocation --command-id "$cmd" --instance-id "$instance" \
    --query Status --output text 2>/dev/null || echo Pending)
  case "$status" in
    Success|Failed|Cancelled|TimedOut) break ;;
  esac
  sleep 10
done
echo "Status: $status"
aws ssm get-command-invocation --command-id "$cmd" --instance-id "$instance" \
  --query '[StandardOutputContent, StandardErrorContent]' --output text
