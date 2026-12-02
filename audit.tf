# ---------------------------------------------------------------------------
# CloudTrail: multi-region, log file validation, KMS, delivered to the audit bucket
# and streamed to CloudWatch Logs. Management events only (first copy is free).
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/${var.name_prefix}/cloudtrail"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}

resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_252:A CloudTrail SNS topic emails on every log-file delivery (noise). Alerts go through EventBridge rules on GuardDuty, Security Hub, Config and root activity instead. Accepted finding A11.
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.audit.id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.audit.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cwl.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.audit, aws_iam_role_policy.cloudtrail_cwl]
}

# ---------------------------------------------------------------------------
# AWS Config: records resource configuration and evaluates managed rules.
# ---------------------------------------------------------------------------

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name_prefix}-delivery"
  s3_bucket_name = aws_s3_bucket.audit.id
  s3_key_prefix  = "config"

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this, aws_s3_bucket_policy.audit, aws_iam_role_policy.config_delivery]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

locals {
  config_rules = {
    s3-public-read-prohibited  = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3-public-write-prohibited = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    s3-level-public-access     = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
    s3-ssl-requests-only       = "S3_BUCKET_SSL_REQUESTS_ONLY"
    incoming-ssh-disabled      = "INCOMING_SSH_DISABLED"
    ec2-imdsv2-check           = "EC2_IMDSV2_CHECK"
    ec2-no-public-ip           = "EC2_INSTANCE_NO_PUBLIC_IP"
    encrypted-volumes          = "ENCRYPTED_VOLUMES"
    cloud-trail-enabled        = "CLOUD_TRAIL_ENABLED"
    vpc-flow-logs-enabled      = "VPC_FLOW_LOGS_ENABLED"
    root-account-mfa-enabled   = "ROOT_ACCOUNT_MFA_ENABLED"
    iam-root-access-key-check  = "IAM_ROOT_ACCESS_KEY_CHECK"
    iam-user-no-policies-check = "IAM_USER_NO_POLICIES_CHECK"
    iam-unused-credentials     = "IAM_USER_UNUSED_CREDENTIALS_CHECK"
  }
}

locals {
  # CIS: credentials unused for 45 days should be removed (the managed rule defaults to 90).
  config_rule_params = {
    iam-unused-credentials = jsonencode({ maxCredentialUsageAge = "45" })
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.config_rules

  name             = "${var.name_prefix}-${each.key}"
  input_parameters = lookup(local.config_rule_params, each.key, null)

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.this]
}

# ---------------------------------------------------------------------------
# GuardDuty: threat detection. Only the S3 data-events feature is switched on;
# every other paid feature is switched off explicitly so nothing bills by surprise.
# ---------------------------------------------------------------------------

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:This check expects org-wide GuardDuty. This is a single standalone account, so the detector is enabled for this region. Accepted finding A10.
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.this.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "disabled" {
  for_each = toset([
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "EKS_AUDIT_LOGS",
    "LAMBDA_NETWORK_LOGS",
    "RUNTIME_MONITORING",
  ])

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  status      = "DISABLED"
}

# ---------------------------------------------------------------------------
# Security Hub: aggregates findings and runs the CIS and FSBP control sets.
# It depends on AWS Config being on, so the recorder is created first.
# ---------------------------------------------------------------------------

resource "aws_securityhub_account" "this" {
  enable_default_standards  = false
  auto_enable_controls      = true
  control_finding_generator = "SECURITY_CONTROL"

  depends_on = [aws_config_configuration_recorder_status.this]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/cis-aws-foundations-benchmark/v/5.0.0"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "nist" {
  count = var.enable_nist_800_53_standard ? 1 : 0

  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/nist-800-53/v/5.0.0"

  depends_on = [aws_securityhub_account.this]
}
