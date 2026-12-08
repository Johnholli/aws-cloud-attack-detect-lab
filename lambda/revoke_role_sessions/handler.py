"""Revoke stolen EC2 instance-role credentials.

Trigger: GuardDuty finding UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.*
(the instance's temporary credentials were used from outside AWS or from another account).
MITRE ATT&CK: T1552.005 Unsecured Credentials: Cloud Instance Metadata API.

Temporary credentials cannot be deleted, so this adds an inline deny policy that
rejects every session issued before now. This is the same thing the IAM console's
"Revoke active sessions" button does.
"""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

iam = boto3.client("iam")
sns = boto3.client("sns")

TOPIC = os.environ["ALERT_TOPIC_ARN"]
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"


def notify(subject, body):
    sns.publish(TopicArn=TOPIC, Subject=subject[:100], Message=json.dumps(body, indent=2, default=str))


def roles_from_finding(finding):
    resource = finding.get("resource", {})
    profile_arn = resource.get("instanceDetails", {}).get("iamInstanceProfile", {}).get("arn")
    if profile_arn:
        profile_name = profile_arn.split("/")[-1]
        profile = iam.get_instance_profile(InstanceProfileName=profile_name)["InstanceProfile"]
        return [r["RoleName"] for r in profile["Roles"]]
    # Fallback (guess at field use): GuardDuty puts the role name in accessKeyDetails.userName.
    name = resource.get("accessKeyDetails", {}).get("userName")
    return [name] if name else []


def lambda_handler(event, _context):
    finding = event.get("detail", {})
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    roles = roles_from_finding(finding)
    result = {
        "finding_type": finding.get("type"),
        "severity": finding.get("severity"),
        "roles": roles,
        "revoked_before": now,
        "dry_run": DRY_RUN,
    }

    deny_old_sessions = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RevokeSessionsIssuedBefore",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}},
        }],
    }

    for role in roles:
        if not DRY_RUN:
            iam.put_role_policy(
                RoleName=role,
                PolicyName="lab-quarantine-revoke-sessions",
                PolicyDocument=json.dumps(deny_old_sessions),
            )
    result["action"] = "revoked sessions" if roles else "no role found; investigate manually"

    notify(f"[REMEDIATED] Stolen instance credentials: {', '.join(roles) or 'unknown role'}", result)
    log.info(json.dumps(result))
    return result
