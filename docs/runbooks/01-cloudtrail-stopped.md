# Runbook 01: CloudTrail logging stopped

**Severity:** High · **ATT&CK:** T1562.008 · **Auto-response:** `reenable_cloudtrail` · **Simulate:** `stratus detonate aws.defense-evasion.cloudtrail-stop`

## Detect
- EventBridge rule `cloudtrail-tamper` on `StopLogging`, `PutEventSelectors`, `UpdateTrail`, `DeleteTrail`. Fires within about a minute.
- GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` (minutes later).
- Email: `[REMEDIATED] CloudTrail StopLogging on <trail>`.

## Analyze
```bash
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging \
  --max-results 5 --query 'Events[].CloudTrailEvent' --output text | jq '{time:.eventTime, who:.userIdentity.arn, ip:.sourceIPAddress, agent:.userAgent}'
```
- Attackers stop logging right before the noisy part of an attack. Treat this as "something else is coming" and pull the same principal's activity for the next hour.
- `lookup-events` reads the 90-day Event history, which keeps working even when a trail is stopped.

## Contain
- Confirm logging is back: `aws cloudtrail get-trail-status --name <trail> --query IsLogging`.
- If the actor is an IAM user or role that should not touch CloudTrail, deactivate its keys or revoke its sessions (runbook 05 method).

## Eradicate
- Add an SCP or a permissions boundary denying `cloudtrail:StopLogging`/`DeleteTrail` to everyone except a break-glass role (needs AWS Organizations, so it is documented here but not deployed on the Free Plan).

## Recover
- Note the gap window (stop time to restart time). Event history still covers management events in that window.

## Evidence to keep
CloudTrail event JSON, Lambda log line, GuardDuty finding ID, gap window.

## Lessons learned
- Restart took ___ seconds (from Lambda log). A deleted trail cannot be restarted, so `DeleteTrail` is alert-only and `terraform apply` rebuilds it.
