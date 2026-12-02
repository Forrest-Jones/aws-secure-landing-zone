# aws-secure-landing-zone

[![ci](https://github.com/Forrest-Jones/aws-secure-landing-zone/actions/workflows/ci.yml/badge.svg)](https://github.com/Forrest-Jones/aws-secure-landing-zone/actions/workflows/ci.yml)

A small, opinionated **AWS security baseline in Terraform**: a segmented VPC, a private EC2 instance with **no SSH** (Session Manager only), encrypted storage, least-privilege IAM with **no long-lived keys**, and a detection and alerting pipeline (CloudTrail, GuardDuty, Security Hub with CIS and FSBP, AWS Config, EventBridge to SNS email). Scanned by checkov, tfsec and trivy in CI, with every accepted finding justified in writing.

> ### Honest status
> - **Validated with:** `terraform fmt`, `terraform validate`, `terraform test` (mocked AWS provider, 6 plan-level tests), checkov, tfsec and trivy. All run in GitHub Actions and locally.
> - **Not done:** I have **not deployed this to a real AWS account**, so nothing here has run in production or been observed live. The attack simulations below are documented test steps with *expected* results taken from AWS documentation, not results I observed.
> - The CIS and NIST mappings are my own assessment, not an audit or a certification.
> - Costs in [COST.md](COST.md) are approximate list prices I have not verified against a bill.

## Architecture

```mermaid
flowchart TB
    op["Operator<br/>AWS CLI + Session Manager plugin<br/>short-lived credentials (SSO / MFA role)"]

    subgraph acct["AWS account (one region)"]
        subgraph vpc["VPC 10.0.0.0/16 (2 AZs, NACLs, flow logs)"]
            subgraph pub["Public subnets (NACL: HTTPS from VPC, ephemeral return only)"]
                nat["NAT gateway<br/>(egress_mode = nat)"]
            end
            subgraph priv["Private subnets (NACL: HTTPS out, ephemeral return only)"]
                ec2["EC2 workload<br/>no public IP, no key pair, no inbound rules<br/>IMDSv2 required, encrypted EBS"]
                vpce["SSM interface endpoints<br/>(egress_mode = endpoints)"]
            end
            s3gw["S3 gateway endpoint"]
        end

        ssm["SSM Session Manager<br/>sessions logged to CloudWatch"]
        data[("S3 data bucket<br/>KMS, versioned, TLS-only,<br/>public access blocked")]
        audit[("S3 audit bucket<br/>CloudTrail + Config, KMS")]
        logs[("S3 access-log bucket<br/>SSE-S3")]

        subgraph det["Detection"]
            ct["CloudTrail<br/>multi-region, log validation"]
            gd["GuardDuty"]
            cfg["AWS Config<br/>14 managed rules"]
            sh["Security Hub<br/>CIS 5.0.0 + FSBP"]
        end

        eb["EventBridge rules"]
        sns["SNS topic (KMS)"]
        kms1{{"KMS key: data"}}
        kms2{{"KMS key: audit"}}
    end

    mail["Email"]

    op -->|"HTTPS (TLS)"| ssm
    ssm -.->|"agent dials out"| ec2
    ec2 --- nat
    ec2 --- vpce
    ec2 --> s3gw --> data
    data -->|"access logs"| logs
    audit -->|"access logs"| logs
    ct --> audit
    cfg --> audit
    gd --> sh
    cfg --> sh
    gd --> eb
    sh --> eb
    cfg --> eb
    ct -->|"root activity"| eb
    eb --> sns --> mail
    kms1 -.-> data
    kms1 -.-> ec2
    kms2 -.-> audit
    kms2 -.-> sns
```

Only one of the NAT gateway and the SSM interface endpoints exists at a time (`egress_mode`). Both cost money; see [COST.md](COST.md).

## What it builds

| Area | What is created | Files |
| --- | --- | --- |
| Network | VPC, 2 public + 2 private subnets, IGW, route tables, **one** NAT gateway (flagged cost), free S3 gateway endpoint, default security group emptied, separate NACLs per tier, **VPC Flow Logs** (all traffic) to an encrypted log group | `network.tf` |
| Compute | EC2 (`t3.micro`, Amazon Linux 2023) in a private subnet: no public IP, no key pair, **security group with zero inbound rules**, **IMDSv2 required** (hop limit 1), **KMS-encrypted EBS**, Session Manager preferences (CloudWatch session logging, 20 min idle timeout, KMS) | `compute.tf` |
| Storage | 3 S3 buckets (data, audit, access logs): public access blocked at bucket and account level, versioning, TLS-only policy (plus TLS 1.2 minimum on the data bucket), access logging, lifecycle rules. KMS CMK on data and audit buckets. Account-wide EBS default encryption | `s3.tf`, `kms.tf` |
| IAM | Roles only: instance role (SSM core + prefix-scoped S3 + key use via S3 only), service roles for flow logs / CloudTrail / Config, MFA-gated `security-auditor` and `aws-support` roles, CIS password policy, IAM Access Analyzer. **No IAM users, no access keys.** CI fails if any appear | `iam.tf` |
| Detection | CloudTrail (multi-region, log file validation, KMS, also to CloudWatch Logs), GuardDuty, Security Hub with FSBP and CIS 5.0.0 (NIST 800-53 optional), AWS Config recorder plus 14 managed rules | `audit.tf` |
| Alerting | EventBridge rules (GuardDuty severity >= 4, Security Hub HIGH/CRITICAL, Config NON_COMPLIANT, root user activity) to a KMS-encrypted SNS topic to email | `alerts.tf` |
| Cost guardrail | AWS Budget with email alerts | `budgets.tf` |
| Quality gates | fmt, validate, `terraform test`, checkov, tfsec, trivy, "no static credentials" check | `.github/workflows/ci.yml`, `tests/` |

## Deploy

You need your own AWS account. This repo does not create one.

**Prerequisites:** Terraform >= 1.5 (tested with 1.17.3), AWS CLI v2, the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). Use **short-lived credentials** (IAM Identity Center via `aws sso login`, or an assumed role). Do not create access keys.

```bash
git clone https://github.com/Forrest-Jones/aws-secure-landing-zone.git
cd aws-secure-landing-zone

cp terraform.tfvars.example terraform.tfvars   # set alert_email; choose egress_mode
aws sso login --profile <your-profile>         # or any short-lived credential method
export AWS_PROFILE=<your-profile>

terraform init
terraform plan -out tfplan
terraform apply tfplan
```

1. **Confirm the SNS subscription.** AWS emails `alert_email` a confirmation link. No alerts arrive until you click it.
2. **Connect (no SSH, no keys):**
   ```bash
   aws ssm start-session --target "$(terraform output -raw instance_id)"
   ```
   The principal starting the session needs `kms:GenerateDataKey` on the `alias/lz-audit` key because sessions are KMS-encrypted. An account administrator already has this via the key policy's account delegation. The `security-auditor` role intentionally does not.
3. Session Manager takes a few minutes after boot to register. If the target is not found, wait and retry.
4. **Settings worth knowing:** `egress_mode` (`nat` default / `endpoints` / `none`), `enable_nist_800_53_standard`, `log_retention_days`, `monthly_budget_usd`, `az_suffixes`.

The `SSM-SessionManagerRunShell` document name is account-wide. If you already customised Session Manager preferences, run `terraform import aws_ssm_document.session_preferences SSM-SessionManagerRunShell` first.

State is local by default. For anything beyond a lab, use an encrypted S3 backend with locking.

## Teardown

```bash
terraform destroy
```

- Buckets are created with `force_destroy = true` so destroy works on a lab. **Remove that for real use.**
- KMS keys go into a 7-day pending-deletion window.
- Afterwards, check that nothing is left running: GuardDuty detector, Security Hub, and Config recorder in the region, plus any resources you created by hand during the attack simulations.
- Check Billing the next day.

## Local checks (no AWS account needed)

```bash
terraform init -backend=false
terraform fmt -check -recursive
terraform validate
terraform test                                   # mocked provider
checkov -d . --framework terraform --compact --quiet
tfsec .
trivy config .
```

`terraform test` uses a mocked AWS provider. It proves the plan logic (egress modes, secure settings, input validation). It does **not** prove the resources deploy.

Scan versions and results (also see the CI badge above): [docs/scan-results.md](docs/scan-results.md). Suppressions and the reason for each: [ACCEPTED_FINDINGS.md](ACCEPTED_FINDINGS.md).

## Threat model (STRIDE)

Scope: the single AWS account and VPC this code creates, an operator using Session Manager, and the CI pipeline. Out of scope: the application that would run on the instance, the operator's laptop, and AWS's own control plane.

| STRIDE | Threat | Mitigation in this repo | Residual risk |
| --- | --- | --- | --- |
| **S**poofing | Attacker uses a stolen long-lived access key | No IAM users or access keys created; CI blocks them; humans use SSO or MFA-gated roles; Config rules for root keys, root MFA, unused credentials | A human could still create a key by hand. Config and Security Hub detect it, they do not prevent it. An SCP would prevent it (needs AWS Organizations, not included) |
| **S**poofing | Someone logs in as the root user | `root-activity` EventBridge rule emails on root console sign-in or API activity; Config rules for root MFA and root access keys | Root MFA must be enabled by hand. This code cannot do it |
| **T**ampering | Attacker edits or deletes CloudTrail logs to hide activity | Log file validation; audit bucket versioned, KMS-encrypted, public access blocked, TLS-only, access-logged; separate audit key | An account admin can still stop the trail. No S3 Object Lock or MFA delete here. A log-archive account would be the next step |
| **T**ampering | Security group or instance setting changed away from baseline | Config rules (SSH open, IMDSv2, public IP, encrypted volumes) plus Security Hub controls alert on drift; `terraform plan` shows drift | Detective, not preventive |
| **R**epudiation | Operator denies running commands on the instance | CloudTrail records `StartSession`; Session Manager session contents stream to an encrypted CloudWatch log group; no shared SSH keys | Session logs are only as trustworthy as the account's log retention and access controls |
| **I**nformation disclosure | Public S3 bucket or data over plaintext | Block Public Access at bucket and account level; TLS-only bucket policies; TLS 1.2 minimum on the data bucket; KMS CMKs; EBS default encryption; Access Analyzer; Config rules for public read/write and SSL-only | The access-log bucket uses SSE-S3, because S3 server access logging cannot write to KMS buckets (A5) |
| **I**nformation disclosure | Instance credentials stolen through SSRF to the metadata service | IMDSv2 required, hop limit 1, role scoped to one S3 prefix, key use limited to S3 via `kms:ViaService` | A compromised app on the box can still use the role's S3 prefix |
| **D**enial of service | Resources deleted or an alert flood hides real events | Versioned buckets; 7-day KMS deletion window; alert thresholds (GuardDuty >= 4, Security Hub HIGH/CRITICAL) | A destructive admin is out of scope. No WAF, Shield, or autoscaling because there is no public endpoint |
| **E**levation of privilege | Compromised instance role escalates | Role has SSM core plus one S3 prefix and one key via S3; no IAM, STS, or wildcard resource permissions; SG has no inbound rules; no key pair | `AmazonSSMManagedInstanceCore` is broad for SSM actions. It is AWS-maintained and needed for Session Manager |
| **E**levation of privilege | A human role becomes an admin backdoor | `security-auditor` and `aws-support` roles require MFA and carry read-only or support policies only | They trust the account root, so any principal allowed to call `sts:AssumeRole` (with MFA) can use them |
| **S/T** (supply chain) | Malicious change to Terraform or CI actions | Actions pinned by commit SHA, `permissions: contents: read`, Dependabot for actions and Terraform providers, provider lock file committed, PR-time scans | No signed commits or branch protection enforced by this repo itself |

## Control mapping

**CIS AWS Foundations Benchmark v5.0.0.** Requirement numbers come from the "Mapping of controls to CIS requirements" table in the [AWS Security Hub documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html), which I read on 2026-12-02. "Implemented" means the Terraform configures it. "Detective" means a Config rule or Security Hub control would report it, but this code does not enforce it. "Manual" means it is not covered.

| CIS req. | Security Hub control | Status | How |
| --- | --- | --- | --- |
| 1.2 | Account.1 | Manual | Security contact is set by hand in the account |
| 1.3 | IAM.4 | Detective | Config rule `iam-root-access-key-check` |
| 1.4 / 1.5 | IAM.9 / IAM.6 | Manual + detective | Root MFA set by hand; Config rule `root-account-mfa-enabled` |
| 1.7 / 1.8 | IAM.15 / IAM.16 | Implemented | `aws_iam_account_password_policy` (14+ chars, reuse prevention 24) |
| 1.9 | IAM.5 | Not applicable | No IAM users are created |
| 1.11 | IAM.22 | Detective | Config rule `iam-unused-credentials` (45 days) |
| 1.14 | IAM.2 | Detective | Config rule `iam-user-no-policies-check` |
| 1.16 | IAM.18 | Implemented | `aws-support` role with `AWSSupportAccess` |
| 1.19 | IAM.28 | Implemented | IAM Access Analyzer (account) |
| 2.1.1 | S3.5 | Implemented | TLS-only deny on all three buckets, Config rule `s3-ssl-requests-only` |
| 2.1.4 | S3.1 / S3.8 | Implemented | Public access block on every bucket and at account level |
| 3.1 | CloudTrail.1 | Implemented | Multi-region trail, read and write management events |
| 3.2 | CloudTrail.4 | Implemented | `enable_log_file_validation = true` |
| 3.3 | Config.1 | Implemented, with caveat | Recorder is on with all supported types. It uses a custom role, so Security Hub may note that it is not the service-linked role. I did not verify this live |
| 3.4 | CloudTrail.7 | Implemented | Audit bucket server access logging |
| 3.5 | CloudTrail.2 | Implemented | Trail encrypted with the audit CMK |
| 3.6 | KMS.4 | Implemented | `enable_key_rotation = true` on both keys |
| 3.7 | EC2.6 | Implemented | `aws_flow_log` on the VPC, traffic type ALL |
| 5.1.1 | EC2.7 | Implemented | `aws_ebs_encryption_by_default` + default CMK |
| 5.2 | EC2.21 | Implemented, with caveat | No NACL rule opens 22 or 3389 as a service. The public NACL's NAT return-traffic range includes 3389, so this may still be flagged (A9) |
| 5.3 / 5.4 | EC2.53 / EC2.54 | Implemented | The workload security group has no inbound rules |
| 5.5 | EC2.2 | Implemented | `aws_default_security_group` with no rules |
| 5.7 | EC2.8 | Implemented | `http_tokens = "required"` on the instance |

**NIST SP 800-53 Rev. 5.** My mapping of what each part of the design supports. It is not an assessment.

| Family / control | Supported by |
| --- | --- |
| AC-2 Account management | No IAM users; role-only access; Access Analyzer; Config rules on unused credentials |
| AC-3 Access enforcement | Resource and bucket policies; KMS key policies; Block Public Access |
| AC-6 Least privilege | Prefix-scoped S3 role, `kms:ViaService`, MFA-gated read-only roles |
| AC-17 Remote access | Session Manager only; no inbound ports; idle timeout; session logging |
| AU-2 / AU-12 Audit events and generation | CloudTrail, VPC Flow Logs, Session Manager logs, S3 access logs |
| AU-6 Audit review and reporting | EventBridge alerts, Security Hub aggregation |
| AU-9 Protection of audit information | Audit bucket versioning, KMS, no public access, TLS-only; log file validation (AU-10 related) |
| AU-11 Audit record retention | CloudWatch retention (default 365 days), S3 lifecycle (730 days) |
| CA-7 Continuous monitoring | Config rules, Security Hub standards, GuardDuty |
| CM-2 / CM-6 Baseline and configuration settings | Terraform as the baseline; Config rules detect drift |
| IA-5 Authenticator management | Password policy; no static keys; MFA conditions on human roles |
| IR-4 / IR-5 Incident handling and monitoring | GuardDuty and Security Hub findings routed to email |
| SC-7 Boundary protection | Public/private subnets, NACLs, security groups, no public IP, no inbound |
| SC-8 Transmission confidentiality | TLS-only S3 policies, Session Manager over TLS, TLS 1.2 minimum on the data bucket |
| SC-12 / SC-13 Key management and cryptography | CMKs with rotation, separate keys per purpose |
| SC-28 Protection at rest | EBS, S3, CloudWatch Logs and SNS encrypted with KMS (one bucket SSE-S3, A5) |
| SI-4 System monitoring | GuardDuty, flow logs, Config |

## Attack simulation (safe test steps)

These steps are for **your own sandbox account** after deploying. I have not run them, since I have no AWS account for this project. The "expected" column is what AWS documentation says should happen. Nothing here attacks anything outside your account. Clean up every resource you create by hand.

Timing: GuardDuty sample findings usually appear within minutes. Config rule evaluations on a new or changed resource usually take a few minutes. Some Security Hub checks run on a schedule and can take hours. Alert emails need the SNS subscription confirmed first.

### 1. GuardDuty: sample findings through the whole alert path

```bash
DETECTOR=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty create-sample-findings --detector-id "$DETECTOR" \
  --finding-types "Recon:EC2/PortProbeUnprotectedPort" "UnauthorizedAccess:EC2/TorClient"
```

- **Expected:** sample findings (titles prefixed `[SAMPLE]`) appear in GuardDuty and Security Hub, and the `guardduty` EventBridge rule emails you if the severity is 4 or above.
- **Shows:** the detection-to-email pipeline works. Sample findings are fake data; they do not prove GuardDuty detects a real attack.
- **Clean up:** `aws guardduty archive-findings` for the sample findings, or just let them age out.

### 2. AWS Config: world-open SSH on a security group

```bash
VPC=$(terraform output -raw vpc_id)
SG=$(aws ec2 create-security-group --group-name sim-open-ssh --description "simulation: delete me" --vpc-id "$VPC" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 22 --cidr 0.0.0.0/0
```

- **Expected:** the Config rule `lz-incoming-ssh-disabled` marks the group NON_COMPLIANT, Security Hub raises an EC2 security-group control finding, and the `config` EventBridge rule emails you.
- **Shows:** a risky misconfiguration is detected, and a human is told.
- **Clean up:** `aws ec2 delete-security-group --group-id "$SG"`.

### 3. AWS Config: S3 bucket without a TLS-only policy

```bash
B="sim-no-tls-$(aws sts get-caller-identity --query Account --output text)-$RANDOM"
aws s3api create-bucket --bucket "$B" --region us-east-1
```

- **Expected:** `lz-s3-ssl-requests-only` marks the bucket NON_COMPLIANT. Public access stays blocked because of the account-level setting, so this is a TLS finding, not a public-exposure finding.
- **Clean up:** `aws s3api delete-bucket --bucket "$B"`.

### 4. Drift: downgrade the instance to IMDSv1

```bash
aws ec2 modify-instance-metadata-options --instance-id "$(terraform output -raw instance_id)" --http-tokens optional
```

- **Expected:** Config rule `lz-ec2-imdsv2-check` becomes NON_COMPLIANT and the `config` rule emails you. `terraform plan` shows the drift.
- **Clean up:** `terraform apply` puts `http_tokens = "required"` back.

### 5. Root usage alert

Signing in as the root user once and signing out is the simplest safe test. **Expected:** the `root-activity` rule emails `[ROOT USAGE] ConsoleLogin ...`. Do this only with the account owner's approval and use MFA.

### 6. What this does **not** show

No real intrusion is simulated. I do not claim GuardDuty would catch a particular attack. For real adversary emulation in your own lab, look at Stratus Red Team or Pacu against a throwaway account.

## What I learned / interview talking points

Everything below comes from designing, scanning and testing this repo. None of it comes from running it in production.

- **Private by default, and why SSM instead of a bastion.** No inbound rule, no key pair, no public IP. Session Manager is outbound-only, uses IAM for access control, and gives me CloudTrail records plus session logs. That removes SSH key management from the threat model entirely.
- **The cost of "private".** A private instance still needs a path to SSM. A NAT gateway or three interface endpoints each cost real money. I made the choice a variable (`egress_mode`), defaulted it, flagged it in COST.md, and added a budget alarm.
- **Scanner findings are not all equal.** Of the findings the scanners raised, some were real (I fixed them: AZ pinning, Session Manager encryption, NACL range), some were AWS constraints (S3 access logs cannot use KMS), and some were false positives (a KMS key policy's `Resource: "*"`). I documented each accepted one with a reason instead of globally disabling rules.
- **A trade-off I chose not to game.** The public NACL return-traffic range technically includes port 3389. Carving it out would satisfy a scanner but could randomly break NAT connections, so I documented it (A9) and noted that Security Hub's EC2.21 may flag it.
- **Testing infrastructure without an account.** `terraform test` with a mocked provider checks plan logic (modes, secure settings, input validation) for free. It is not a substitute for a real deploy, and I say so.
- **Detective vs preventive.** Most of the alerting here is detective. An AWS Organizations SCP to deny `iam:CreateAccessKey`, or to protect CloudTrail, would make some of these controls preventive. That is a next step.
- **No long-lived keys.** The repo creates no IAM users or access keys, humans use SSO or MFA-gated roles, and CI fails if the code tries to add any.
- **Next steps I would take:** deploy to a sandbox account and capture evidence; add CloudWatch metric filters and alarms for the remaining CIS monitoring requirements; move to Organizations with a separate log-archive account, S3 Object Lock and SCPs; add a GitHub OIDC role so CI can run `terraform plan` with no stored credentials.

## OT / energy angle

The same pattern (segmented tiers, deny-by-default, one-way-in, centralised logging) maps to OT network design. See [ot/README.md](ot/README.md) for how this lines up with IEC 62443 zones and conduits and what does not transfer.

## Repository layout

```
.
├── main.tf  versions.tf  providers.tf  variables.tf  outputs.tf
├── network.tf    VPC, subnets, NAT/endpoints, SGs, NACLs, flow logs
├── compute.tf    EC2 (IMDSv2, encrypted EBS), Session Manager settings
├── s3.tf         3 buckets, account-wide S3/EBS guardrails
├── kms.tf        2 CMKs
├── iam.tf        roles only
├── audit.tf      CloudTrail, Config, GuardDuty, Security Hub
├── alerts.tf     EventBridge -> SNS -> email
├── budgets.tf    cost alarm
├── tests/        terraform test (mocked provider)
├── ot/           IEC 62443 mapping note
├── docs/         scan results
├── COST.md  ACCEPTED_FINDINGS.md
└── .github/      CI + Dependabot
```

## License

MIT
