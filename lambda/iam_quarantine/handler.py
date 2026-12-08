"""Contain IAM persistence: new admin users and access keys created for someone else.

Trigger: EventBridge rule on IAM API calls AttachUserPolicy, PutUserPolicy,
CreateAccessKey and AddUserToGroup (IAM events only arrive in us-east-1).
MITRE ATT&CK: T1098 Account Manipulation, T1098.001 Additional Cloud Credentials,
T1136.003 Create Account: Cloud Account.

Safety: users listed in PROTECTED_PRINCIPALS (your own admin) are never touched.
"""
import json
import logging
import os

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

iam = boto3.client("iam")
sns = boto3.client("sns")

TOPIC = os.environ["ALERT_TOPIC_ARN"]
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
PROTECTED = {p.strip() for p in os.environ.get("PROTECTED_PRINCIPALS", "").split(",") if p.strip()}
DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll"
ADMIN_POLICIES = {"arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/IAMFullAccess"}


def notify(subject, body):
    sns.publish(TopicArn=TOPIC, Subject=subject[:100], Message=json.dumps(body, indent=2, default=str))


def caller_name(identity):
    if identity.get("type") == "IAMUser":
        return identity.get("userName")
    return identity.get("arn", "").split("/")[-1]


def inline_policy_is_admin(document):
    if isinstance(document, str):
        document = json.loads(document)
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        actions = stmt.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if stmt.get("Effect") == "Allow" and ("*" in actions or "iam:*" in actions):
            return True
    return False


def quarantine(user, reason):
    """Attach AWSDenyAll and deactivate every access key. Reversible: see scripts/release-quarantine.sh."""
    actions = []
    if not DRY_RUN:
        iam.attach_user_policy(UserName=user, PolicyArn=DENY_ALL)
        iam.tag_user(UserName=user, Tags=[{"Key": "lab-quarantine", "Value": reason[:250]}])
    actions.append("attached AWSDenyAll")
    for key in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
        if key["Status"] == "Active":
            if not DRY_RUN:
                iam.update_access_key(UserName=user, AccessKeyId=key["AccessKeyId"], Status="Inactive")
            actions.append(f"deactivated key {key['AccessKeyId'][:8]}...")
    return actions


def lambda_handler(event, _context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    params = detail.get("requestParameters") or {}
    identity = detail.get("userIdentity", {})
    actor = caller_name(identity)
    target = params.get("userName")
    log.info("event=%s actor=%s target=%s", event_name, actor, target)

    if detail.get("errorCode") or not target:
        return {"action": "none", "reason": "call failed or no target user"}
    if target in PROTECTED:
        log.info("target %s is protected; alert only", target)
        notify(f"[ALERT] {event_name} on protected user {target}", {"actor": actor, "params": params})
        return {"action": "alert-only", "target": target}

    result = {"event": event_name, "actor": actor, "target": target, "dry_run": DRY_RUN}

    if event_name == "AttachUserPolicy" and params.get("policyArn") in ADMIN_POLICIES:
        result["actions"] = quarantine(target, f"admin policy attached by {actor}")
    elif event_name == "PutUserPolicy" and inline_policy_is_admin(params.get("policyDocument", "{}")):
        result["actions"] = quarantine(target, f"admin inline policy by {actor}")
    elif event_name == "AddUserToGroup":
        result["actions"] = ["alert-only: review the group's permissions"]
    elif event_name == "CreateAccessKey" and target != actor:
        # Someone minted a key for ANOTHER user: classic backdoor. Disable just that key.
        key_id = (detail.get("responseElements") or {}).get("accessKey", {}).get("accessKeyId")
        if key_id and not DRY_RUN:
            iam.update_access_key(UserName=target, AccessKeyId=key_id, Status="Inactive")
        result["actions"] = [f"deactivated new key {str(key_id)[:8]}..."]
    else:
        return {"action": "none", "event": event_name, "target": target}

    notify(f"[REMEDIATED] IAM {event_name} on {target}", result)
    log.info(json.dumps(result))
    return result
