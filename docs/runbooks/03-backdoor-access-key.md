# Runbook 03: Access key created for another user

**Severity:** High · **ATT&CK:** T1098.001 · **Auto-response:** `iam_quarantine` (deactivate key) · **Simulate:** `stratus detonate aws.persistence.iam-backdoor-user`

## Detect
- EventBridge rule `iam-persistence` on `CreateAccessKey` where `requestParameters.userName` differs from the caller. Creating a key for **yourself** is ignored; minting one for **someone else** is the backdoor pattern.

## Analyze
```bash
aws iam list-access-keys --user-name <target>
aws iam get-access-key-last-used --access-key-id <key-id>
```
- Was the new key used before it was deactivated? Check `get-access-key-last-used` and CloudTrail for that key ID.

## Contain
- Done automatically: the new key is `Inactive`. Manual: `aws iam update-access-key --user-name <u> --access-key-id <k> --status Inactive`.

## Eradicate
- Delete the key after evidence is captured: `aws iam delete-access-key ...`.
- Review how the actor got `iam:CreateAccessKey` on other users (the weak-mode dev user has `iam:Get*`/`List*` only, so check the actor's policies).

## Manual variant: "leaked key"
To practice a leaked-key response by hand: create a key for `attack-detect-lab-dev-user` from the console, use it from your laptop
(`aws s3 ls` with that profile), then work this runbook as if it was found in a public repo. Delete it at the end.

## Lessons learned
- Real leaked keys are often found by GitHub secret scanning or AWS's own `AWSCompromisedKeyQuarantine` policy. Project 3 adds Gitleaks to stop keys being committed in the first place.

## What happened in my run
CloudTrail recorded the `CreateAccessKey` call, but the EventBridge rule's `MatchedEvents` metric stayed at zero, so the
Lambda never ran. The trail was healthy (multi-region, global events, logging), and invoking the Lambda directly worked.
I contained the key by hand:
```bash
aws iam update-access-key --user-name <user> --status Inactive \
  --access-key-id $(aws iam list-access-keys --user-name <user> --query "AccessKeyMetadata[0].AccessKeyId" --output text)
```
Lesson: test every detection end to end, and give critical IAM detections a second path.
