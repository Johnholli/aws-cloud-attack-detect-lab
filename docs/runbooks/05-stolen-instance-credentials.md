# Runbook 05: EC2 instance credentials used outside AWS

**Severity:** High · **ATT&CK:** T1552.005 · **Auto-response:** `revoke_role_sessions` · **Simulate:** `stratus detonate aws.credential-access.ec2-steal-instance-credentials`

## Detect
- GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` (or `.InsideAWS`). Expect **5 to 20 minutes** of delay.
- EventBridge rule `credential-exfiltration` routes the finding to the Lambda.

## Analyze
- Finding fields: `resource.instanceDetails.instanceId`, `resource.accessKeyDetails.accessKeyId` (starts with `ASIA`, temporary), `service.action.awsApiCallAction.remoteIpDetails`.
- How were the credentials taken? IMDSv1 + SSRF is the classic path. The weak-mode host allows IMDSv1; hardened mode requires IMDSv2.

## Contain
- Done automatically: inline policy `lab-quarantine-revoke-sessions` denies every session issued before the finding. New sessions (the instance refreshes its credentials) keep working, so the app is not broken.
- Manual equivalent: IAM console > Roles > the role > **Revoke active sessions**.

## Eradicate
- Require IMDSv2 (`http_tokens = "required"`), set hop limit 1, and patch whatever let the attacker read metadata.
- Consider isolating the instance: swap its security group for one with no rules, snapshot the EBS volume for forensics.

## Recover
- Leave the revoke policy in place: it only blocks sessions issued before the incident, so it is safe to keep. In the lab, `./scripts/release-quarantine.sh` removes it so Stratus can clean up.

## Lessons learned
- Detection here depends on GuardDuty and is slow compared with the API-call rules. Note the delay you measured: ___ minutes.
