# Runbook 02: S3 bucket policy backdoor to another account

**Severity:** High · **ATT&CK:** T1537, T1530 · **Auto-response:** `s3_lockdown` · **Simulate:** `stratus detonate aws.exfiltration.s3-backdoor-bucket-policy`

## Detect
- EventBridge rule `s3-policy-change` on `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPublicAccessBlock`.
- Lambda flags any `Allow` statement whose principal is `*` or an account that is not ours. Deny statements and service principals (CloudTrail, Config) are ignored, so normal Terraform applies don't trigger it.
- Security Hub S3 controls and IAM Access Analyzer (hardened mode) will also report external access.

## Analyze
- The alert email contains the **removed policy**. Look at the foreign account ID in `Principal`. Is it a known partner or vendor?
- What data is in the bucket? Were objects read? (S3 data events are off in this lab to save cost, so you can't answer this here. In production you would enable data events on sensitive buckets.)

## Contain
- Done automatically: bucket policy deleted and bucket-level Block Public Access enforced.
- Manual equivalent: `aws s3api delete-bucket-policy --bucket <b>` and `aws s3api put-public-access-block ...`.

## Eradicate
- Find who wrote the policy (`userIdentity` in the event) and review that principal's permissions. `s3:PutBucketPolicy` should be rare.

## Recover
- If the bucket legitimately needed a policy, restore only the safe statements from the copy in the alert.

## Lessons learned
- Deleting the whole policy is blunt. A better version would remove only the risky statements.
