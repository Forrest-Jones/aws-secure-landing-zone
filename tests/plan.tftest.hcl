# Offline unit tests: no AWS account or credentials are needed because the
# provider is mocked. These check the plan logic (egress modes, secure defaults,
# input validation). They do NOT prove the resources deploy successfully.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
    }
  }

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }

  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }

  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-1a", "us-east-1b"]
    }
  }

  mock_data "aws_ssm_parameter" {
    defaults = {
      value = "ami-0123456789abcdef0"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"Mock\",\"Effect\":\"Allow\",\"Action\":\"s3:ListAllMyBuckets\",\"Resource\":\"*\"}]}"
    }
  }

  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
    }
  }

  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:123456789012:log-group:/mock"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/mock"
    }
  }

  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:us-east-1:123456789012:mock"
    }
  }

  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::mock-bucket"
    }
  }
}

variables {
  alert_email = "security@example.com"
}

run "default_nat_mode_secure_instance" {
  command = plan

  assert {
    condition     = aws_instance.workload.metadata_options[0].http_tokens == "required"
    error_message = "IMDSv2 must be required."
  }

  assert {
    condition     = aws_instance.workload.root_block_device[0].encrypted == true
    error_message = "Root volume must be encrypted."
  }

  assert {
    condition     = aws_instance.workload.associate_public_ip_address == false
    error_message = "Instance must not have a public IP."
  }

  assert {
    condition     = length(aws_nat_gateway.this) == 1
    error_message = "Default egress mode should create exactly one NAT gateway."
  }

  assert {
    condition     = aws_cloudtrail.this.is_multi_region_trail == true && aws_cloudtrail.this.enable_log_file_validation == true
    error_message = "CloudTrail must be multi-region with log file validation."
  }

  assert {
    condition     = aws_s3_bucket_versioning.data.versioning_configuration[0].status == "Enabled"
    error_message = "Data bucket must be versioned."
  }

  assert {
    condition     = aws_kms_key.data.enable_key_rotation == true && aws_kms_key.audit.enable_key_rotation == true
    error_message = "Both CMKs must rotate."
  }
}

run "endpoints_mode_has_no_nat" {
  command = plan

  variables {
    egress_mode = "endpoints"
  }

  assert {
    condition     = length(aws_nat_gateway.this) == 0 && length(aws_eip.nat) == 0
    error_message = "endpoints mode must not create a NAT gateway or EIP."
  }

  assert {
    condition     = length(aws_vpc_endpoint.ssm) == 3
    error_message = "endpoints mode must create the three SSM interface endpoints."
  }
}

run "none_mode_has_no_egress_path" {
  command = plan

  variables {
    egress_mode = "none"
  }

  assert {
    condition     = length(aws_nat_gateway.this) == 0 && length(aws_vpc_endpoint.ssm) == 0
    error_message = "none mode must create neither NAT nor interface endpoints."
  }
}

run "rejects_bad_egress_mode" {
  command = plan

  variables {
    egress_mode = "internet-gateway-direct"
  }

  expect_failures = [var.egress_mode]
}

run "rejects_bad_email" {
  command = plan

  variables {
    alert_email = "not-an-email"
  }

  expect_failures = [var.alert_email]
}

run "nist_standard_is_opt_in" {
  command = plan

  variables {
    enable_nist_800_53_standard = true
  }

  assert {
    condition     = length(aws_securityhub_standards_subscription.nist) == 1
    error_message = "NIST 800-53 subscription should exist when enabled."
  }
}
