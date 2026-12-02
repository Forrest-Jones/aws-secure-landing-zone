# ---------------------------------------------------------------------------
# Alerting path: EventBridge rule -> SNS topic (KMS-encrypted) -> email
# ---------------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-security-alerts"
  kms_master_key_id = aws_kms_key.audit.arn
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "AllowEventBridgePublish"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sns:Publish", "sns:Subscribe"]
    resources = [aws_sns_topic.alerts.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# The subscriber must click the confirmation link AWS emails. Until then nothing is delivered.
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  alert_rules = {
    guardduty = {
      description = "GuardDuty findings with severity >= 4 (medium and above)"
      pattern = {
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail        = { severity = [{ numeric = [">=", 4] }] }
      }
      paths    = { severity = "$.detail.severity", title = "$.detail.title", type = "$.detail.type", region = "$.region" }
      template = "\"[GuardDuty] severity <severity>: <title> (<type>) in <region>\""
    }

    securityhub = {
      description = "New HIGH or CRITICAL Security Hub findings"
      pattern = {
        source        = ["aws.securityhub"]
        "detail-type" = ["Security Hub Findings - Imported"]
        detail = {
          findings = {
            Severity    = { Label = ["HIGH", "CRITICAL"] }
            Workflow    = { Status = ["NEW"] }
            RecordState = ["ACTIVE"]
          }
        }
      }
      paths    = { label = "$.detail.findings[0].Severity.Label", title = "$.detail.findings[0].Title", resource = "$.detail.findings[0].Resources[0].Id" }
      template = "\"[Security Hub] <label>: <title> on <resource>\""
    }

    config = {
      description = "AWS Config rule evaluated a resource as NON_COMPLIANT"
      pattern = {
        source        = ["aws.config"]
        "detail-type" = ["Config Rules Compliance Change"]
        detail        = { newEvaluationResult = { complianceType = ["NON_COMPLIANT"] } }
      }
      paths    = { rule = "$.detail.configRuleName", resource = "$.detail.resourceId", type = "$.detail.resourceType" }
      template = "\"[Config] NON_COMPLIANT: rule <rule> on <type> <resource>\""
    }

    root-activity = {
      description = "Root user console sign-in or API activity"
      pattern = {
        "detail-type" = ["AWS Console Sign In via CloudTrail", "AWS API Call via CloudTrail"]
        detail        = { userIdentity = { type = ["Root"] } }
      }
      paths    = { event = "$.detail.eventName", ip = "$.detail.sourceIPAddress", region = "$.region" }
      template = "\"[ROOT USAGE] <event> from <ip> in <region>\""
    }
  }
}

resource "aws_cloudwatch_event_rule" "alerts" {
  for_each = local.alert_rules

  name          = "${var.name_prefix}-${each.key}"
  description   = each.value.description
  event_pattern = jsonencode(each.value.pattern)
}

resource "aws_cloudwatch_event_target" "alerts" {
  for_each = local.alert_rules

  rule = aws_cloudwatch_event_rule.alerts[each.key].name
  arn  = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths    = each.value.paths
    input_template = each.value.template
  }
}
