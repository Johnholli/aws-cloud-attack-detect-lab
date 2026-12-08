#!/usr/bin/env bash
# Safety checks before you deploy anything. Exits non-zero on a hard failure.
set -uo pipefail

RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; RST=$'\e[0m'
fail=0
ok()   { echo "${GRN}PASS${RST} $*"; }
warn() { echo "${YEL}WARN${RST} $*"; }
bad()  { echo "${RED}FAIL${RST} $*"; fail=1; }

echo "== Tools"
for t in aws terraform jq; do
  command -v "$t" >/dev/null && ok "$t installed" || bad "$t not installed"
done
for t in stratus prowler session-manager-plugin; do
  command -v "$t" >/dev/null && ok "$t installed" || warn "$t not installed (needed later, see README)"
done

echo "== Identity"
if ! ident=$(aws sts get-caller-identity --output json 2>/dev/null); then
  bad "AWS CLI has no working credentials (run: aws configure sso, or aws configure)"
  exit 1
fi
arn=$(jq -r .Arn <<<"$ident"); account=$(jq -r .Account <<<"$ident")
echo "     caller: $arn"
if [[ "$arn" == *":root" ]]; then
  bad "You are using the ROOT user. Create an admin IAM user (or IAM Identity Center user) and use that."
else
  ok "not using root"
fi

region=$(aws configure get region 2>/dev/null || true); region=${AWS_REGION:-${region:-unset}}
[[ "$region" == "us-east-1" ]] && ok "region is us-east-1" || bad "region is '$region'; export AWS_REGION=us-east-1 (IAM events only reach EventBridge there)"

echo "== Account guardrails"
summary=$(aws iam get-account-summary --output json 2>/dev/null || echo '{}')
if [[ $(jq -r '.SummaryMap.AccountMFAEnabled // 0' <<<"$summary") == "1" ]]; then
  ok "root user has MFA"
else
  bad "root user has NO MFA. Console > root user > Security credentials > Assign MFA device."
fi

if [[ "$arn" == *":user/"* ]]; then
  me=${arn##*/}
  if [[ $(aws iam list-mfa-devices --user-name "$me" --query 'length(MFADevices)' --output text 2>/dev/null) -gt 0 ]]; then
    ok "your IAM user '$me' has MFA"
  else
    warn "your IAM user '$me' has no MFA device"
  fi
fi

budgets=$(aws budgets describe-budgets --account-id "$account" --query 'length(Budgets)' --output text 2>/dev/null || echo 0)
if [[ "$budgets" =~ ^[0-9]+$ && "$budgets" -gt 0 ]]; then
  ok "$budgets AWS Budget(s) configured"
else
  bad "no AWS Budget found. Billing > Budgets > Create budget > 'Zero spend' or a \$10 monthly cost budget with email alerts."
fi

echo "== Conflicts with existing services (one per region)"
gd_err=$(aws guardduty list-detectors --region us-east-1 2>&1 >/dev/null || true)
if [[ "$gd_err" == *SubscriptionRequired* ]]; then
  warn "GuardDuty/Security Hub are not available on the AWS Free plan: set enable_guardduty = false and enable_security_hub = false, or upgrade to the paid plan"
elif [[ -n $(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text 2>/dev/null | grep -v None) ]]; then
  warn "GuardDuty already enabled in us-east-1: set enable_guardduty = false in terraform.tfvars"
else
  ok "no existing GuardDuty detector"
fi
if aws securityhub describe-hub --region us-east-1 >/dev/null 2>&1; then
  warn "Security Hub already enabled: set enable_security_hub = false, or disable it first"
else
  ok "Security Hub not yet enabled"
fi
if [[ $(aws configservice describe-configuration-recorders --region us-east-1 --query 'length(ConfigurationRecorders)' --output text 2>/dev/null) -gt 0 ]]; then
  warn "an AWS Config recorder already exists (only one allowed per region): set enable_security_hub = false"
else
  ok "no existing AWS Config recorder"
fi

echo
if [[ $fail -eq 0 ]]; then
  echo "${GRN}Preflight passed.${RST} Next: cd terraform && terraform init && terraform apply"
else
  echo "${RED}Fix the FAIL lines above before deploying.${RST}"
fi
exit $fail
