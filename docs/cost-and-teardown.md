# Cost and teardown

On the AWS Free Plan nothing is charged to your card: usage draws down your credits.

> **Free plan limit:** GuardDuty and Security Hub are not available on the AWS Free plan (API calls fail with `SubscriptionRequiredException`). Set `enable_guardduty = false` and `enable_security_hub = false`, or upgrade to the paid plan (remaining credits carry over). The EventBridge auto-remediation and Prowler scans work either way; attack 5 needs GuardDuty.
Estimates below are for **one weekend (about 48 hours) of the lab running**. They are
**guesses from public pricing**, not measured. Check Billing > Bills the next day for the real number.

| Resource | Why it costs | Weekend estimate |
|---|---|---|
| EC2 t3.micro + 8 GB gp3 | Free Plan eligible instance type; credits apply | ~$0.50 |
| Public IPv4 address | $0.005/hour for every public IP | ~$0.25 |
| GuardDuty | Per GB of CloudTrail/flow/DNS logs analyzed; a tiny lab produces very little. The 30-day trial may not apply on the Free Plan. | ~$1 to $3 |
| Security Hub CSPM | Per security check; CIS + FSBP on a small account | ~$1 to $4 |
| AWS Config | $0.003 per configuration item recorded; Stratus creates and deletes resources | ~$1 to $3 |
| KMS key (hardened mode) | $1/month, prorated | ~$0.10 |
| CloudTrail (one trail, management events) | First copy is free | $0 |
| Lambda, EventBridge, SNS email | Inside free usage | $0 |
| S3 logs | A few MB | ~$0.01 |
| Stratus Red Team resources | Short-lived EC2, users, buckets created per technique | ~$0.50 |
| **Total** | | **~$5 to $15** |

Things this lab avoids on purpose because they are expensive: NAT gateways (~$1/day each),
VPC interface endpoints (~$0.24/day each), CloudTrail data events, GuardDuty runtime and malware protection,
CloudWatch Logs for CloudTrail.

## Teardown (do this every time you stop for more than a day)

```bash
./scripts/teardown.sh
```

It runs, in order:
1. `release-quarantine.sh`, then `stratus cleanup --all` (Stratus can't delete users the Lambda quarantined, so release runs first).
2. `terraform state rm` for the account-wide good settings (password policy, EBS default encryption,
   S3 Block Public Access, Access Analyzer) so **they stay on** after the lab is gone.
3. `terraform destroy`.
4. A verification pass listing anything that survived (instances, GuardDuty, Security Hub, Config, buckets, Stratus users, Elastic IPs).

To pause without destroying: `aws ec2 stop-instances --instance-ids $(terraform -chdir=terraform output -raw instance_id)`.
GuardDuty, Security Hub and Config keep billing while enabled, so destroy if you are away more than a day.
