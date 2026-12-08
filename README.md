# AWS Cloud Attack-and-Detect Lab

> Terraform builds a small, deliberately misconfigured AWS environment. I attack it with
> [Stratus Red Team](https://github.com/DataDog/stratus-red-team), custom CloudTrail + EventBridge
> detections (mapped to GuardDuty finding types) catch it, and Lambda fixes it automatically in seconds. A Prowler CIS scan and a Lynis Linux audit,
> before and after hardening, show how much the fixes improved the score.

![Terraform](https://img.shields.io/badge/Terraform-1.6%2B-7B42BC) ![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900) ![Python](https://img.shields.io/badge/Python-3.12-3776AB) ![Tests](https://img.shields.io/badge/unit%20tests-12%20passing-brightgreen) ![CIS](https://img.shields.io/badge/CIS%20pass%20rate-50%25%E2%86%9259.6%25-blue)

## Results

Measured on my own AWS account, December 2026.

| Metric | Before (weak) | After (hardened) |
|---|---|---|
| Prowler CIS AWS Foundations 4.0 pass rate | 50.0% (47 pass / 47 fail) | **59.6%** (56 pass / 38 fail) |
| Lynis hardening index (Linux host) | 69 / 100 | **76 / 100** |

| Attack | Result | Time to fix |
|---|---|---|
| 1. Stop CloudTrail logging | Auto-remediated: logging restarted, email alert | **6 seconds** |
| 2. Backdoor S3 bucket policy to an outside account | Auto-remediated: policy removed (copy kept as evidence), public access blocked | **7 seconds** |
| 3. Create an access key for another user | Recorded by CloudTrail; EventBridge rule never fired (see below). Contained by hand with [runbook 03](docs/runbooks/03-backdoor-access-key.md) | manual |
| 4. Create a new admin user | Not run: same IAM delivery path as attack 3 | |
| 5. Steal EC2 instance credentials | Not run: needs GuardDuty, which the AWS Free plan does not allow | |

Screenshots: [`docs/results/screenshots/`](docs/results/screenshots). Redacted Prowler summaries: [before](docs/results/prowler-before.md), [after](docs/results/prowler-after.md).

### What didn't work, and why

- **IAM events never reached EventBridge (attack 3).** CloudTrail recorded `CreateAccessKey`, the trail was multi-region with global service events and logging, and the rule was enabled on the default bus in us-east-1. The rule's `MatchedEvents` metric still stayed at zero, and invoking the Lambda directly worked. So the gap is in event delivery, not in the detection logic. I did not find the root cause. A production fix would not rely on a single path: add a scheduled Lambda that polls CloudTrail for IAM changes as a backstop, or send CloudTrail to CloudWatch Logs with metric filters.
- **GuardDuty and Security Hub are not available on the AWS Free plan** (`SubscriptionRequiredException`). The lab supports them (`enable_guardduty`, `enable_security_hub`), but the results above ran without them, and without AWS Config.
- **Remaining CIS failures (38):** 15 are CloudWatch alarm checks, which need CloudTrail in CloudWatch Logs (extra cost; this lab uses EventBridge instead). 12 are account-level IAM items such as a hardware MFA key on root, an AWS Support role and access key rotation. 1 is AWS Config, which is off on the Free plan.

## Detection on the AWS Free plan

GuardDuty and Security Hub need a paid AWS plan (on the Free plan they return `SubscriptionRequiredException`).
Instead of dropping detection, the lab builds it by hand, which is the same logic those services run for you:

| Layer | Managed service (paid plan) | What this lab uses on the Free plan |
|---|---|---|
| Threat detection | GuardDuty | CloudTrail management events matched by EventBridge rules ([`remediation.tf`](terraform/remediation.tf)) |
| Response | GuardDuty or Security Hub automation | 4 least-privilege Lambda functions, alerting through SNS ([`lambda/`](lambda)) |
| Posture / compliance | Security Hub CSPM (CIS, FSBP) | Prowler CIS AWS Foundations 4.0, before and after |

Each custom detection is mapped to the GuardDuty finding type it stands in for in the [attack matrix](docs/attack-matrix.md).
The managed services are not removed: `enable_guardduty` and `enable_security_hub` in `terraform.tfvars` switch
GuardDuty, Security Hub CSPM (CIS 3.0 + FSBP) and AWS Config on with one variable on a paid account. **The results in this README
were produced without them**; GuardDuty was not run.

What custom rules can't replace: GuardDuty's behavioral and threat-intel findings, such as instance credentials
used from outside AWS (attack 5). Those need GuardDuty itself.

## What this shows

| Skill | Where |
|---|---|
| Infrastructure as code | [`terraform/`](terraform): VPC, subnets, routing, CloudTrail, Lambda, EventBridge, plus GuardDuty, Config and Security Hub behind toggles |
| Network design | Hand-built VPC with public and private subnets, flow logs, no inbound management ports ([architecture](docs/architecture.md)) |
| Threat detection | Custom CloudTrail/EventBridge detections mapped to MITRE ATT&CK and to GuardDuty finding types ([attack matrix](docs/attack-matrix.md)); 3 attacks run and measured |
| Automated incident response | 4 Python Lambdas, each with its own least-privilege role ([`lambda/`](lambda)) |
| Incident handling | NIST 800-61 style [runbooks](docs/runbooks) for every attack |
| Compliance / posture | Prowler CIS AWS Foundations 4.0 as the posture layer (Security Hub CSPM role), before and after |
| Linux hardening | SSH, sysctl, auditd, auto security patches, scored with Lynis ([`scripts/linux/`](scripts/linux)) |
| Testing | Offline unit tests for the remediation logic ([`tests/`](tests)) |
| Troubleshooting | Traced a detection gap through CloudTrail, EventBridge metrics and a direct Lambda invoke (see Results) |

## Architecture

```mermaid
flowchart LR
  S[Stratus Red Team] -->|attacks| AWS
  subgraph AWS[AWS us-east-1]
    CT[CloudTrail] --> EB{{EventBridge}}
    GD[GuardDuty] --> EB
    GD --> SH[Security Hub]
    CFG[Config] --> SH
    EB --> L[Lambda auto-remediation x4]
    L --> SNS[SNS email]
  end
  P[Prowler CIS] -.->|before / after| AWS
```
Full diagram and design decisions: [docs/architecture.md](docs/architecture.md).

## The attacks

| # | Attack (Stratus technique) | ATT&CK | Caught by | Automatic fix |
|---|---|---|---|---|
| 1 | Stop CloudTrail logging | T1562.008 | EventBridge rule (GuardDuty equivalent: `Stealth:IAMUser/CloudTrailLoggingDisabled`) | Restart logging |
| 2 | Backdoor an S3 bucket policy to another account | T1537 | EventBridge rule + Lambda policy check | Delete policy, block public access |
| 3 | Create an access key for another user | T1098.001 | EventBridge | Deactivate the key |
| 4 | Create a new admin user | T1136.003 | EventBridge | Attach `AWSDenyAll`, disable keys |
| 5 | Steal EC2 instance credentials and use them outside AWS | T1552.005 | GuardDuty only (paid plan; not run) | Revoke all older role sessions |

## Run it yourself

**Cost:** about $5 to $15 of AWS credits for a weekend (estimate, see [cost and teardown](docs/cost-and-teardown.md)).
GuardDuty, Security Hub and Config bill while they are on. **Tear down when you stop.**

### 0. Account safety first
Follow [docs/account-setup.md](docs/account-setup.md): MFA on root, a non-root admin user, a budget alarm. Then:
```bash
export AWS_REGION=us-east-1
./scripts/preflight.sh
```

### 1. Tools
| Tool | Install |
|---|---|
| Terraform 1.6+ | <https://developer.hashicorp.com/terraform/install> |
| AWS CLI v2 + Session Manager plugin | <https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html> |
| Stratus Red Team | `brew tap datadog/stratus-red-team https://github.com/DataDog/stratus-red-team && brew install datadog/stratus-red-team/stratus-red-team`, or a binary from the [releases page](https://github.com/DataDog/stratus-red-team/releases) |
| Prowler | `pip install prowler` |
| jq, Python 3.12 | package manager |

### 2. Deploy the weak baseline
```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars   # set alert_email and protected_principals
make test        # 12 offline unit tests, no AWS needed
make init apply  # ~5 minutes. Confirm the two SNS subscription emails.
```

### 3. Score the "before"
```bash
make scan-before       # Prowler CIS -> docs/results/prowler-before.md (takes 10 to 20 minutes)
```

### 4. Attack
```bash
stratus list --platform aws          # confirm the technique IDs exist in your version
./scripts/run-attack.sh aws.defense-evasion.cloudtrail-stop
./scripts/check-detections.sh        # what fired, what got fixed
./scripts/release-quarantine.sh && stratus cleanup aws.defense-evasion.cloudtrail-stop
```
Repeat for each technique (`./scripts/run-attack.sh list`). Work the matching [runbook](docs/runbooks) for each one and screenshot the alert email and the Lambda log (and the GuardDuty finding, if enabled).

### 5. Harden and score the "after"
```bash
make harden                     # terraform apply -var posture=hardened (replaces the host with an encrypted, IMDSv2-only one)
make linux-before               # baseline Lynis score on the new host
make linux-harden linux-after   # host hardening, then Lynis again
make scan-after                 # if Security Hub and Config are on, wait ~30 minutes so they re-evaluate
```
Hardened mode removes the open SSH group, requires IMDSv2, encrypts EBS, scopes the dev user, enforces TLS and versioning on the data bucket,
locks the default security group, encrypts CloudTrail with a rotating KMS key, and turns on an account password policy,
EBS default encryption, S3 Block Public Access and IAM Access Analyzer.

### 6. Tear down
```bash
make teardown
```
Keeps the good account-wide settings, destroys everything else, then lists anything left over.

## Repository layout
```
terraform/            all infrastructure (flat files by concern)
  network.tf          VPC, subnets, routes, flow logs
  logging.tf          log bucket, CloudTrail, KMS
  detection.tf        GuardDuty, Config, Security Hub CSPM (toggles, off on the Free plan)
  compute.tf          lab host (SSM-managed)
  posture.tf          weak targets and their hardened fixes
  remediation.tf      SNS, Lambdas, EventBridge rules
lambda/<function>/    one handler per response
tests/                offline unit tests (pytest)
scripts/              preflight, attacks, detections, Prowler, quarantine release, teardown
scripts/linux/        host hardening + Lynis audit, run through SSM
docs/                 architecture, attack matrix, runbooks, cost, results
```

## Safety notes
- Everything is tagged `Project=attack-detect-lab` and deployed to one region.
- The auto-remediation never touches users in `protected_principals`.
- Terraform never creates IAM access keys, so no secrets land in state. State is local and gitignored.
- Prowler raw output (with account IDs) goes to a gitignored folder; only redacted summaries are committed.
- Stratus Red Team detonates real (benign) attack techniques in **your own** account only. Never point it at an account you do not own.

## What I learned

- **Event-driven response is fast when the event arrives.** CloudTrail to EventBridge rules fixed attacks in 6 to 7 seconds, way faster than a human or a GuardDuty finding.

- **A detection you haven't tested is a guess.** My IAM rule looked correct, but it never fired in my account. Running the attack is what exposed it and a single detection path is a single point of failure. 

- **Free-tier limits shape the design.** GuardDuty, Security Hub and AWS Organizations aren't available on the AWS Free plan, so I made each one a toggle instead of hard-coding it.

- **Hardening is incremental.** The infrastructure fixes moved the CIS score from 50% to 59.6%. Most of what's left (CloudWatch alarms, account-level IAM) is about monitoring and process, not one more Terraform resource.

- **Teardown is part of the code.** My first teardown failed because it destroyed with the wrong settings. It now reads the deployed posture before destroying.

## Next steps
- Add a scheduled CloudTrail polling Lambda or CloudTrail to CloudWatch Logs metric filters as a second detection path for IAM events, then rerun attacks 3 and 4. 
- Run attack 5 and the GuardDuty and Security Hub (on a paid plan.)