# ---------------------------------------------------------------------------
# Workload instance: private subnet, no public IP, no key pair, no SSH.
# Reached only through SSM Session Manager. IMDSv2 required. Encrypted root volume.
# ---------------------------------------------------------------------------

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "workload" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.private[0].id
  vpc_security_group_ids      = [aws_security_group.workload.id]
  iam_instance_profile        = aws_iam_instance_profile.workload.name
  associate_public_ip_address = false
  ebs_optimized               = true
  # No key_name on purpose: there is no SSH key to lose or leak.

  #checkov:skip=CKV_AWS_126:Detailed (1-minute) monitoring is billed per instance; basic 5-minute metrics are enough for this demo. Accepted finding A4.
  monitoring = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # containers/proxies on the box cannot reach IMDS
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    kms_key_id            = aws_kms_key.data.arn
    delete_on_termination = true
  }

  tags = { Name = "${var.name_prefix}-workload" }

  lifecycle {
    # The AMI parameter always points at the newest image. Do not replace the instance on every apply.
    ignore_changes = [ami]
  }

  # The agent must be able to reach SSM as soon as it boots, so wait for the egress path and session settings.
  depends_on = [
    aws_ssm_document.session_preferences,
    aws_route.private_nat,
    aws_vpc_endpoint.ssm,
  ]
}

# ---------------------------------------------------------------------------
# Session Manager preferences: every session is logged to an encrypted log group
# and idle sessions time out after 20 minutes.
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "ssm_sessions" {
  name              = "/${var.name_prefix}/ssm-sessions"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}

# This document name is account-wide. If you already configured Session Manager
# preferences in this account, import it first:
#   terraform import aws_ssm_document.session_preferences SSM-SessionManagerRunShell
resource "aws_ssm_document" "session_preferences" {
  name            = "SSM-SessionManagerRunShell"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "Session Manager preferences managed by Terraform"
    sessionType   = "Standard_Stream"
    inputs = {
      cloudWatchLogGroupName      = aws_cloudwatch_log_group.ssm_sessions.name
      cloudWatchEncryptionEnabled = true
      cloudWatchStreamingEnabled  = true
      kmsKeyId                    = aws_kms_key.audit.key_id
      s3BucketName                = ""
      s3KeyPrefix                 = ""
      s3EncryptionEnabled         = true
      idleSessionTimeout          = "20"
      maxSessionDuration          = "60"
      runAsEnabled                = false
      runAsDefaultUser            = ""
      shellProfile = {
        linux   = ""
        windows = ""
      }
    }
  })
}
