| Time (UTC) | Technique | Result | Notes |
|---|---|---|---|
| 2026-12-04 07:06 | `aws.defense-evasion.cloudtrail-stop` | Auto-remediated in 6 s | Email not received: SNS subscription was unconfirmed |
| 2026-12-04 07:43 | `aws.exfiltration.s3-backdoor-bucket-policy` | Auto-remediated in 7 s | Foreign principal found, policy removed and saved in the alert |
| 2026-12-05 05:26 | `aws.persistence.iam-backdoor-user` | Contained by hand | CloudTrail recorded CreateAccessKey; EventBridge MatchedEvents = 0 |
