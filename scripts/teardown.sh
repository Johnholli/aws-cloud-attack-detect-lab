#!/usr/bin/env bash
# Tear the whole lab down and prove nothing billable is left.
set -uo pipefail
export AWS_REGION=us-east-1
here=$(cd "$(dirname "$0")/.." && pwd)

echo "== 1. Clean up Stratus Red Team resources"
"$here/scripts/release-quarantine.sh" || true
if command -v stratus >/dev/null; then
  stratus cleanup --all || true
else
  echo "(stratus not installed, skipping)"
fi

echo "== 2. Keep the good account-level settings (password policy, EBS encryption, S3 block public access, Access Analyzer)"
cd "$here/terraform" || exit 1
for r in aws_iam_account_password_policy.strict aws_ebs_encryption_by_default.on \
         aws_s3_account_public_access_block.on aws_accessanalyzer_analyzer.account; do
  terraform state rm "${r}[0]" 2>/dev/null && echo "kept $r" || true
done

echo "== 3. terraform destroy (using the posture currently deployed)"
posture=$(terraform output -raw posture 2>/dev/null || echo weak)
terraform destroy -auto-approve -var "posture=$posture"

echo "== 4. Verify nothing is left (all lines should be empty / None)"
echo "EC2 instances:   $(aws ec2 describe-instances --filters Name=tag:Project,Values=attack-detect-lab Name=instance-state-name,Values=pending,running,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
echo "GuardDuty:       $(aws guardduty list-detectors --query 'DetectorIds' --output text 2>/dev/null || echo 'None (not enabled / not on Free plan)')"
echo "Security Hub:    $(aws securityhub describe-hub --query HubArn --output text 2>/dev/null || echo None)"
echo "Config recorder: $(aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[].name' --output text)"
echo "Lab buckets:     $(aws s3api list-buckets --query "Buckets[?starts_with(Name, 'attack-detect-lab')].Name" --output text)"
echo "Stratus users:   $(aws iam list-users --query "Users[?contains(UserName, 'stratus')].UserName" --output text)"
echo "Elastic IPs:     $(aws ec2 describe-addresses --query 'Addresses[].PublicIp' --output text)"
echo
echo "If you ran hardened mode, its KMS key is scheduled for deletion in 7 days; that is expected."
echo "Check Billing > Bills tomorrow to confirm daily charges stopped."
