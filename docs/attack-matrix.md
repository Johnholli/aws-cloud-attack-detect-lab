# Attack matrix

The lab ran on an AWS Free plan account, where GuardDuty and Security Hub are not available. Every detection
that actually ran is a custom one: a CloudTrail event matched by an EventBridge rule, handled by a Lambda.
The "Managed equivalent" column shows the GuardDuty finding type (or other managed control) each custom detection
stands in for. That mapping is my own reading of the GuardDuty finding list; GuardDuty was **not** run in these results.

| # | Stratus technique | MITRE ATT&CK | Custom detection (ran) | Managed equivalent it stands in for | Auto-response | Measured result | Runbook |
|---|---|---|---|---|---|---|---|
| 1 | `aws.defense-evasion.cloudtrail-stop` | T1562.008 Disable or Modify Cloud Logs | EventBridge on `StopLogging`, `PutEventSelectors`, `UpdateTrail`, `DeleteTrail` | GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` | `reenable_cloudtrail` restarts logging | Fixed in 6 s | [01](runbooks/01-cloudtrail-stopped.md) |
| 2 | `aws.exfiltration.s3-backdoor-bucket-policy` | T1537 Transfer Data to Cloud Account | EventBridge on `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPublicAccessBlock`; Lambda flags principals outside the account | No direct GuardDuty finding for a cross-account grant. Closest: IAM Access Analyzer external-access finding; for public grants, GuardDuty `Policy:S3/BucketAnonymousAccessGranted` | `s3_lockdown` deletes the policy and blocks public access | Fixed in 7 s | [02](runbooks/02-s3-backdoor-policy.md) |
| 3 | `aws.persistence.iam-backdoor-user` | T1098.001 Additional Cloud Credentials | EventBridge on `CreateAccessKey` where the target user is not the caller | GuardDuty `Persistence:IAMUser/AnomalousBehavior` (fires only if the call is unusual for that identity) | `iam_quarantine` deactivates the new key | Rule never fired (event did not reach EventBridge); contained by hand | [03](runbooks/03-backdoor-access-key.md) |
| 4 | `aws.persistence.iam-create-admin-user` | T1136.003 Create Cloud Account; T1098 | EventBridge on `AttachUserPolicy` (AdministratorAccess) or admin `PutUserPolicy` | GuardDuty `Persistence:IAMUser/AnomalousBehavior` or `PrivilegeEscalation:IAMUser/AnomalousBehavior` | `iam_quarantine` attaches AWSDenyAll and disables keys | Not run (same IAM delivery path as 3) | [04](runbooks/04-new-admin-user.md) |
| 5 | `aws.credential-access.ec2-steal-instance-credentials` | T1552.005 Cloud Instance Metadata API | None. This one needs GuardDuty's view of where credentials are used | GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | `revoke_role_sessions` denies all sessions issued before now (wired to the GuardDuty finding) | Not run (needs GuardDuty, paid plan) | [05](runbooks/05-stolen-instance-credentials.md) |

**Posture layer.** Prowler's CIS AWS Foundations 4.0 scan fills the role Security Hub CSPM's CIS and FSBP standards would play:
50.0% before hardening, 59.6% after.

Plus passive findings from the weak baseline: open SSH security group (GuardDuty `Recon:EC2/PortProbeUnprotectedPort`
once scanners find it), IMDSv1, unencrypted EBS, over-privileged IAM user, missing password policy.

Time to fix = Lambda log timestamp minus the CloudTrail `eventTime`.
Verify the exact technique IDs against `stratus list --platform aws` before you run them, since Stratus adds and renames techniques between releases.
