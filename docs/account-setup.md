# Account setup: do this before `terraform apply`

These four steps take about 20 minutes and protect you from the two real risks of a
personal lab: a stolen root login and a surprise bill. `scripts/preflight.sh` checks them.

## 1. MFA on the root user
1. Sign in as root at <https://console.aws.amazon.com/>.
2. Top right account menu > **Security credentials** > **Assign MFA device**.
3. Use an authenticator app or a passkey/security key.
4. Make sure the root user has **no access keys**. Delete any you find.

After this, stop using root. Lock the password and MFA device away.

## 2. A non-root admin to do the work
Pick one:

- **IAM Identity Center (recommended):** IAM Identity Center > Enable > create a user >
  assign it to this account with the `AdministratorAccess` permission set. Then on your
  laptop run `aws configure sso` and use short-lived credentials. No long-lived keys.
  Note: enable Identity Center as an account instance, and **do not create an AWS
  Organization**. On the Free Plan, joining or creating an Organization moves you to the paid plan.
- **IAM user (simpler):** IAM > Users > Create user `lab-admin`, attach `AdministratorAccess`,
  turn on MFA, create one access key for the CLI, and run `aws configure`. Delete the key when the lab is done.

Put this user's name in `protected_principals` in `terraform/terraform.tfvars`, so the
auto-remediation never quarantines you.

## 3. A budget alarm
Billing and Cost Management > **Budgets** > Create budget > use the **Zero spend** template or a
**Monthly cost budget of $10** with email alerts at 50%, 80% and 100%. (On the Free Plan, setting up a budget is
one of the activities that earns extra credits.)

Also turn on Billing > **Free Tier / credits usage alerts** so you see credit burn.

## 4. CLI region
```bash
export AWS_REGION=us-east-1
aws sts get-caller-identity   # must NOT end in :root
./scripts/preflight.sh
```
