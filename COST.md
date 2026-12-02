# COST.md: what is and is not free

Prices below are **approximate us-east-1 list prices that I wrote down from AWS pricing pages and have not re-verified against a live bill** (this project has not been deployed; see the README). Always check the AWS pricing pages and your own Billing console. Free-tier terms depend on when your account was created: older accounts get the 12-month free tier, newer accounts may be on a credit-based free plan. Check which one you have before you deploy.

**Rule of thumb: deploy, test, and `terraform destroy` the same day.** With the default settings, a few hours of testing should cost on the order of a dollar or less, but leaving it running will cost real money, mostly from the NAT gateway.

A `aws_budgets_budget` (default $20/month, emails at 50% and 100% actual and 100% forecast) is part of the stack so a forgotten deployment gets noticed.

## Not free (the ones that matter)

| Resource | Why it is here | Approx. cost | How to avoid it |
| --- | --- | --- | --- |
| **NAT gateway** (`egress_mode = "nat"`, default) | Lets the private instance reach SSM and package repos | ~$0.045/hr (~$33/mo) plus ~$0.045/GB processed | Use `egress_mode = "endpoints"` or `"none"`, and destroy when done |
| **Elastic IP for the NAT** | Public IPv4 is billed | ~$0.005/hr (~$3.65/mo) | Same as above |
| **SSM interface endpoints** (`egress_mode = "endpoints"`) | Private path to Session Manager, three endpoints in one AZ | ~$0.01/hr each (~$22/mo for three) plus data | Use `"nat"` for a short test, or destroy when done |
| **AWS Config** | Required by Security Hub; evaluates 14 managed rules | Per configuration item recorded and per rule evaluation (small for a mostly empty account) | Destroy when done |
| **Security Hub** | CIS + FSBP controls | 30-day trial, then billed per security check and finding ingestion | Destroy before the trial ends, or accept the cost |
| **GuardDuty** | Threat detection | 30-day trial, then billed on analysed event volume. Only the S3 data-events feature is on; EBS malware, RDS, EKS, Lambda and runtime features are explicitly disabled | Destroy before the trial ends |
| **KMS customer-managed keys** (2) | Encryption at rest with rotation | ~$1/key/month (prorated) plus request charges beyond the free requests | Keys are scheduled for deletion on destroy (7-day window) |
| **CloudWatch Logs** (flow logs, CloudTrail, SSM sessions) | Detection and audit evidence | Ingestion beyond the free monthly allowance, plus storage | Lower `log_retention_days`, destroy when done |
| **EC2 + EBS** | The workload instance (`t3.micro`, 8 GB gp3) | Free within free-tier hours/storage on eligible accounts, otherwise ~$0.0104/hr plus a few cents of EBS | Stop or destroy when not in use |
| **S3** (3 buckets) | Data, audit logs, access logs | Free within the free-tier allowance on eligible accounts, otherwise cents | Tiny at this scale |
| **Detailed EC2 monitoring** | Intentionally **off** (accepted finding A4) | Would be billed per instance | n/a |

## Free (as far as I know)

- VPC, subnets, route tables, internet gateway, security groups, network ACLs, S3 gateway endpoint
- IAM roles/policies, IAM Access Analyzer (external access analyzer)
- CloudTrail first management-event trail (S3 storage is separate)
- EventBridge rules for AWS service events, SNS email notifications within the free allowance
- SSM Session Manager itself
- AWS Budgets (first two budgets)

## Cheapest way to run it

1. `egress_mode = "nat"` for a single sitting, or `"endpoints"` if you want to demonstrate the no-internet-egress design.
2. Run the attack simulations from the README.
3. `terraform destroy`.
4. Check the Billing console the next day, and confirm no GuardDuty, Security Hub, or Config resources remain in the region.

`terraform validate`, `terraform test`, and all three scanners run with no AWS account and cost nothing.
