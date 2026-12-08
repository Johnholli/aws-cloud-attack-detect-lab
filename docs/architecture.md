# Architecture

```mermaid
flowchart LR
  subgraph Attacker["Attack simulation (your laptop)"]
    S[Stratus Red Team]
  end

  subgraph AWS["AWS account, us-east-1"]
    subgraph VPC["VPC 10.20.0.0/16"]
      subgraph PUB["Public subnet 10.20.1.0/24"]
        EC2["EC2 lab host (AL2023)<br/>SSM only, IMDSv2 when hardened"]
      end
      PRIV["Private subnet 10.20.11.0/24<br/>(no internet route)"]
    end
    IAM["IAM dev user (over-privileged in weak mode)"]
    DATA["S3 data bucket"]

    CT["CloudTrail (multi-region)"] --> LOGS[("S3 log bucket<br/>CloudTrail, Flow Logs, Config")]
    VPC -. flow logs .-> LOGS
    CFG["AWS Config"] --> SH["Security Hub CSPM<br/>CIS 3.0 + FSBP"]
    GD["GuardDuty"] --> SH

    CT -- API calls --> EB{{"EventBridge rules"}}
    GD -- findings --> EB
    EB --> L1["λ reenable_cloudtrail"]
    EB --> L2["λ s3_lockdown"]
    EB --> L3["λ iam_quarantine"]
    EB --> L4["λ revoke_role_sessions"]
    EB -- "severity >= 4" --> SNS2["SNS findings"]
    L1 & L2 & L3 & L4 --> SNS["SNS alerts"]
  end

  S -- "detonate techniques" --> AWS
  SNS --> MAIL["Email"]
  SNS2 --> MAIL
  P["Prowler CIS scan<br/>before / after"] -. reads .-> AWS
```

## Design decisions

| Decision | Why |
|---|---|
| Hand-built VPC instead of the default VPC | Shows subnetting, route tables, IGW and flow logs; the default VPC is a CIS finding on its own. |
| No NAT gateway; host in a public subnet with **no inbound rules** | NAT costs ~$30/month. SSM Session Manager needs only outbound 443, so no SSH key or open port is needed (except the deliberate weak-mode finding). |
| EventBridge on CloudTrail API calls for most responses | Fires in seconds. GuardDuty findings take 5 to 20 minutes, so they are used only where the signal needs GuardDuty (credential exfiltration). |
| One Lambda per response, each with its own role | Least privilege per function. `iam_quarantine` can attach exactly one policy (`AWSDenyAll`) through an `iam:PolicyARN` condition. |
| Quarantine instead of delete | Reversible and keeps evidence for the investigation. `release-quarantine.sh` undoes it. |
| `PROTECTED_PRINCIPALS` allow-list | Auto-remediation that can lock out the operator is a real outage risk. |
| `posture = weak / hardened` variable | The same code produces the "before" and "after" environments, so the Prowler score change is reproducible. |
| us-east-1 only | IAM is global and its CloudTrail events only reach EventBridge in us-east-1. |

## Known trade-offs (talk about these in interviews)
- `revoke_role_sessions` can write an inline policy on **any** role in the account. Scoping it by tag or path would be tighter, but Stratus creates roles with names the lab can't predict.
- The GuardDuty notify topic is not KMS-encrypted, because the AWS-managed SNS key does not let EventBridge publish. A customer-managed key fixes that for about $1/month.
- `s3_lockdown` deletes the **whole** bucket policy when any statement is risky. It saves the old policy in the alert so a human can restore the safe parts.
- State is local. A team would use an S3 backend with locking.
