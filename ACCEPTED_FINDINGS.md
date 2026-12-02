# Accepted findings

CI runs checkov, tfsec and trivy and **fails on any unsuppressed finding**. A finding is only suppressed when it is a false positive, an inherent AWS constraint, or a deliberate cost/scope trade-off. Every suppression is an inline comment next to the code (`#checkov:skip=...`, `#tfsec:ignore:...`, `#trivy:ignore:...`) and has a row here. Nothing is hidden in a global ignore file.

Current local result: checkov 0 failed (341 passed, 18 skipped), tfsec 0 problems, trivy config 0 misconfigurations. See [docs/scan-results.md](docs/scan-results.md).

| ID | Scanner rule(s) | Where | Why it is accepted | Type |
| --- | --- | --- | --- | --- |
| A1 | checkov CKV_AWS_109, 111, 356 | `kms.tf` `data.aws_iam_policy_document.data_key` | A KMS **key policy** always has `Resource = "*"`, which means "this key". The only statement delegates to the account root, which is the AWS default. | False positive |
| A2 | checkov CKV_AWS_109, 111, 356 | `kms.tf` `data.aws_iam_policy_document.audit_key` | Same as A1. The service-principal statements (CloudTrail, CloudWatch Logs, EventBridge) are scoped with `aws:SourceArn`, `aws:SourceAccount` or encryption-context conditions. | False positive |
| A3 | tfsec `aws-ec2-no-public-egress-sgr`, trivy AVD-AWS-0104 | `network.tf` `workload_https_internet` | In `egress_mode = "nat"` the instance must reach public SSM and package endpoints, so egress is TCP 443 to `0.0.0.0/0`. It is **only 443 and only in nat mode**; `endpoints` and `none` modes restrict egress to the VPC CIDR and the S3 prefix list. Inbound is empty. | Accepted risk, narrowed |
| A4 | checkov CKV_AWS_126 | `compute.tf` `aws_instance.workload` | Detailed (1-minute) monitoring is billed per instance. Basic monitoring is enough here. | Cost trade-off |
| A5 | checkov CKV_AWS_145, tfsec `aws-s3-encryption-customer-key`, trivy AVD-AWS-0132 | `s3.tf` log bucket | S3 **server access logging cannot deliver to a bucket encrypted with SSE-KMS**, so that one bucket uses SSE-S3 (AES256). The data and audit buckets use KMS CMKs. | AWS constraint |
| A6 | checkov CKV_AWS_18, tfsec `aws-s3-enable-bucket-logging`, trivy AVD-AWS-0089 | `s3.tf` log bucket | It is the access-log target. Logging it to itself would create a loop. Its own access is covered by CloudTrail. | By design |
| A7 | checkov CKV_AWS_144 | `s3.tf`, all 3 buckets | Cross-region replication doubles storage and adds IAM and KMS surface. Out of scope for a single-account lab. Versioning is on. | Scope/cost trade-off |
| A8 | checkov CKV2_AWS_62 | `s3.tf`, all 3 buckets | No consumer for S3 event notifications in this project. | Scope |
| A9 | checkov CKV_AWS_231, tfsec `aws-ec2-no-public-ingress-acl`, trivy AVD-AWS-0105 | `network.tf` `public_in_ephemeral`, `private_in_ephemeral` | NACLs are stateless, so return traffic for connections the NAT gateway or instance opened must be allowed from any source. The rule opens **no service**: nothing listens on the NAT gateway and the instance has no inbound security-group rule. The private rule is limited to ports 32768-65535. The public rule uses 1024-65535 as AWS documents for NAT gateways, which technically includes 3389, so **Security Hub control EC2.21 may still flag the public NACL** in a live account. I did not try to dodge that by carving 3389 out of the range, because a NAT gateway can pick any source port and that would randomly break an outbound connection. | Accepted risk, documented |
| A10 | checkov CKV2_AWS_3 | `audit.tf` GuardDuty detector | The check expects organisation-wide GuardDuty. This is one standalone account with the detector enabled in the region. | Scope |
| A11 | checkov CKV_AWS_252 | `audit.tf` CloudTrail | A CloudTrail SNS topic sends a notification for every log-file delivery, which would flood the inbox. Alerting uses EventBridge rules on GuardDuty, Security Hub, Config and root activity instead. | Design choice |
| A12 | tfsec `aws-iam-no-policy-wildcards`, trivy AVD-AWS-0057 | `iam.tf` `data.aws_iam_policy_document.workload` | The `:*` suffix is the **log-stream** part of a specific log group ARN, which is how CloudWatch Logs authorises `CreateLogStream` and `PutLogEvents`. The log group itself is a single named group. | False positive |

## How to challenge one

Delete the suppression comment, run the scanners, and see what it says. The point of listing them is that a reviewer can do exactly that.
