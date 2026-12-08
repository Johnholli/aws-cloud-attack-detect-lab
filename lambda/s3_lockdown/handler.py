"""Remove S3 bucket policies that grant access to the public or to another AWS account.

Trigger: EventBridge rule on S3 API calls PutBucketPolicy, PutBucketAcl and
DeleteBucketPublicAccessBlock.
MITRE ATT&CK: T1537 Transfer Data to Cloud Account / T1530 Data from Cloud Storage.
"""
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

s3 = boto3.client("s3")
sns = boto3.client("sns")

TOPIC = os.environ["ALERT_TOPIC_ARN"]
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"


def notify(subject, body):
    sns.publish(TopicArn=TOPIC, Subject=subject[:100], Message=json.dumps(body, indent=2, default=str))


def _principals(statement):
    """Return every AWS principal string in a policy statement."""
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    if not isinstance(principal, dict):
        return []
    aws = principal.get("AWS", [])
    return [aws] if isinstance(aws, str) else list(aws)


def risky_statements(policy, account_id):
    """Allow statements that reach outside this account. Deny statements and service principals are fine."""
    risky = []
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        for p in _principals(stmt):
            if p == "*" or account_id not in p:
                risky.append({"sid": stmt.get("Sid"), "principal": p, "has_condition": "Condition" in stmt})
    return risky


def lambda_handler(event, _context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    bucket = (detail.get("requestParameters") or {}).get("bucketName")
    actor = detail.get("userIdentity", {}).get("arn", "unknown")
    log.info("event=%s bucket=%s actor=%s", event_name, bucket, actor)

    if detail.get("errorCode") or not bucket:
        return {"action": "none", "reason": "call failed or no bucket"}

    result = {"event": event_name, "bucket": bucket, "actor": actor, "dry_run": DRY_RUN, "actions": []}

    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        policy = {}

    findings = risky_statements(policy, event["account"])
    result["risky_statements"] = findings

    if findings:
        if not DRY_RUN:
            s3.delete_bucket_policy(Bucket=bucket)
        result["actions"].append("deleted bucket policy (saved copy below)")
        result["removed_policy"] = policy

    if event_name in ("PutBucketAcl", "DeleteBucketPublicAccessBlock") or findings:
        if not DRY_RUN:
            s3.put_public_access_block(
                Bucket=bucket,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
        result["actions"].append("enforced bucket public access block")

    if not result["actions"]:
        log.info("policy change looks safe; no action")
        return {"action": "none", "bucket": bucket}

    notify(f"[REMEDIATED] S3 {event_name} on {bucket}", result)
    log.info(json.dumps(result, default=str))
    return result
