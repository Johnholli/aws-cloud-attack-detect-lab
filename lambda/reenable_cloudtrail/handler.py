"""Re-enable CloudTrail logging after tampering.

Trigger: EventBridge rule on CloudTrail API calls StopLogging, PutEventSelectors,
UpdateTrail and DeleteTrail.
MITRE ATT&CK: T1562.008 Impair Defenses: Disable or Modify Cloud Logs.
"""
import json
import logging
import os

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

cloudtrail = boto3.client("cloudtrail")
sns = boto3.client("sns")

TOPIC = os.environ["ALERT_TOPIC_ARN"]
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"


def notify(subject, body):
    sns.publish(TopicArn=TOPIC, Subject=subject[:100], Message=json.dumps(body, indent=2, default=str))


def lambda_handler(event, _context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    actor = detail.get("userIdentity", {}).get("arn", "unknown")
    trail = (detail.get("requestParameters") or {}).get("name")
    log.info("event=%s actor=%s trail=%s", event_name, actor, trail)

    if detail.get("errorCode"):
        log.info("API call failed (%s); nothing to fix", detail["errorCode"])
        return {"action": "none", "reason": "call failed"}

    result = {"event": event_name, "actor": actor, "trail": trail, "dry_run": DRY_RUN}

    if event_name == "DeleteTrail":
        # A deleted trail cannot be restarted. Alert loudly; terraform apply recreates the lab trail.
        result["action"] = "alert-only"
        result["next_step"] = "Trail deleted. Run terraform apply to recreate it and follow runbook 01."
        notify(f"[CRITICAL] CloudTrail trail deleted: {trail}", result)
        return result

    status = cloudtrail.get_trail_status(Name=trail)
    if status.get("IsLogging"):
        result["action"] = "none"
        result["reason"] = "trail is still logging (selectors or settings changed: review manually)"
    elif DRY_RUN:
        result["action"] = "would-start-logging"
    else:
        cloudtrail.start_logging(Name=trail)
        result["action"] = "start-logging"

    notify(f"[REMEDIATED] CloudTrail {event_name} on {trail}", result)
    log.info(json.dumps(result))
    return result
