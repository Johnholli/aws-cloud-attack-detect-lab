# Runbook 04: New IAM user with administrator access

**Severity:** Critical · **ATT&CK:** T1136.003, T1098 · **Auto-response:** `iam_quarantine` (AWSDenyAll + disable keys) · **Simulate:** `stratus detonate aws.persistence.iam-create-admin-user`

## Detect
- EventBridge rule `iam-persistence` on `AttachUserPolicy` with `AdministratorAccess` or `IAMFullAccess`, or `PutUserPolicy` with an `Action: "*"` inline policy.

## Analyze
```bash
aws iam list-attached-user-policies --user-name <u>
aws iam list-user-tags --user-name <u>     # lab-quarantine tag shows who/why
aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=<actor> --max-results 50
```

## Contain
- Done automatically: `AWSDenyAll` attached (an explicit deny beats every allow), all keys inactive, user tagged `lab-quarantine`.
- Users in `PROTECTED_PRINCIPALS` are never touched: alert only.

## Eradicate
- Delete the user once evidence is saved. In the lab: `./scripts/release-quarantine.sh && stratus revert aws.persistence.iam-create-admin-user`.
  (Stratus can't delete a user with a policy it didn't attach, so release first.)

## Recover
- Review every action the new user took between creation and quarantine.

## Lessons learned
- Quarantine took ___ seconds. In a real org, an SCP blocking `iam:CreateUser` outside a pipeline role prevents this outright.
