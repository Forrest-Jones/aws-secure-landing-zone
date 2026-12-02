data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "zone-name"
    values = [for s in var.az_suffixes : "${var.region}${s}"]
  }
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region

  azs = sort(data.aws_availability_zones.available.names)

  trail_name = "${var.name_prefix}-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"

  # Bucket names must be globally unique, so the account id and region are part of the name.
  data_bucket_name  = "${var.name_prefix}-data-${local.account_id}-${local.region}"
  audit_bucket_name = "${var.name_prefix}-audit-${local.account_id}-${local.region}"
  logs_bucket_name  = "${var.name_prefix}-s3logs-${local.account_id}-${local.region}"
}
