# Scan results

Run on 2026-12-02 (US Central) on a Linux x86_64 box, against the committed code. **No AWS account was used.** Re-run them yourself with the commands in the README.

| Tool | Version | Result |
| --- | --- | --- |
| `terraform fmt -check -recursive` | Terraform 1.17.3 | pass |
| `terraform validate` | Terraform 1.17.3, AWS provider 6.74.0 | pass |
| `terraform test` (mocked provider) | Terraform 1.17.3 | 6 passed, 0 failed |
| checkov | 3.4.14 | **0 failed**, 341 passed, 18 skipped (all documented) |
| tfsec | 1.28.14 | **No problems detected** (75 passed, 20 ignored via inline comments) |
| trivy config | 0.77.0 | **0 misconfigurations** |

The "skipped" and "ignored" counts are inline suppressions. Each one is listed with its reason in [../ACCEPTED_FINDINGS.md](../ACCEPTED_FINDINGS.md). tfsec counts one ignore once per policy statement it applies to, which is why its number is larger than the number of comments.

## What these results do and do not show

- They show the Terraform is syntactically valid, internally consistent, and free of the misconfigurations these three scanners know how to find.
- They do **not** show the configuration deploys cleanly in a real account, that every service interaction (for example KMS key policies with CloudTrail and Config delivery) works as intended, or that the controls behave as described. That needs a deploy to a sandbox account.
- Scanners disagree and have false positives. That is why accepted findings are written down.
