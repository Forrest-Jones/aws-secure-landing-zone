variable "region" {
  description = "AWS region to deploy into. us-east-1 is the default because console sign-in and IAM events for the root user are reported there."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "lz"

  validation {
    condition     = can(regex("^[a-z0-9-]{2,12}$", var.name_prefix))
    error_message = "name_prefix must be 2-12 chars of lowercase letters, digits or hyphens (it is used in S3 bucket names)."
  }
}

variable "alert_email" {
  description = "Email address that receives security alerts through SNS. AWS sends a confirmation link that must be clicked."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "egress_mode" {
  description = <<-EOT
    How the private instance reaches AWS Systems Manager (needed for Session Manager).
      nat       - one NAT gateway (default; about $0.045/hr, NOT free-tier). Also allows OS package updates.
      endpoints - three SSM interface VPC endpoints in one AZ (about $0.03/hr, NOT free-tier). No internet egress at all.
      none      - no path out. Cheapest, but Session Manager will not work. Useful only for plan/validate demos.
  EOT
  type        = string
  default     = "nat"

  validation {
    condition     = contains(["nat", "endpoints", "none"], var.egress_mode)
    error_message = "egress_mode must be one of: nat, endpoints, none."
  }
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro is free-tier eligible in many accounts; check your account's free-tier terms."
  type        = string
  default     = "t3.micro"
}

variable "log_retention_days" {
  description = "Retention for CloudWatch log groups. 365 satisfies common benchmarks but ingestion beyond the free 5 GB/month and storage are billed."
  type        = number
  default     = 365
}

variable "enable_nist_800_53_standard" {
  description = "Also subscribe Security Hub to NIST SP 800-53 Rev. 5. Off by default because every extra standard adds Security Hub check cost."
  type        = bool
  default     = false
}

variable "az_suffixes" {
  description = "Availability zone letters to use (two required). Pinned explicitly so the AZ set never changes silently; pick letters your account can see."
  type        = list(string)
  default     = ["a", "b"]

  validation {
    condition     = length(var.az_suffixes) == 2
    error_message = "Exactly two AZ suffixes are required."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly AWS Budget limit in USD. An email goes to alert_email at 50% and 100% of actual spend and at 100% forecasted. Budgets are free for the first two per account."
  type        = number
  default     = 20
}
