# ---------------------------------------------------------------------------
# VPC: 2 AZs, public subnets (NAT/IGW only, nothing else lives there) and private
# subnets (the workload). No IPv6.
# ---------------------------------------------------------------------------

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.name_prefix}-vpc" }
}

# CIS: the default security group must allow no traffic. Declaring it with no rules removes them all.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.name_prefix}-default-DO-NOT-USE" }
}

resource "aws_subnet" "public" {
  count = length(local.azs)

  vpc_id                  = aws_vpc.this.id
  availability_zone       = local.azs[count.index]
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  map_public_ip_on_launch = false

  tags = { Name = "${var.name_prefix}-public-${local.azs[count.index]}", Tier = "public" }
}

resource "aws_subnet" "private" {
  count = length(local.azs)

  vpc_id                  = aws_vpc.this.id
  availability_zone       = local.azs[count.index]
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  map_public_ip_on_launch = false

  tags = { Name = "${var.name_prefix}-private-${local.azs[count.index]}", Tier = "private" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.name_prefix}-igw" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = { Name = "${var.name_prefix}-public-rt" }
}

resource "aws_route_table_association" "public" {
  count = length(aws_subnet.public)

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# --- NAT gateway (egress_mode = "nat"). COST FLAG: not free. One NAT, not one per AZ, on purpose. ---

resource "aws_eip" "nat" {
  count = var.egress_mode == "nat" ? 1 : 0

  domain = "vpc"

  tags = { Name = "${var.name_prefix}-nat-eip" }
}

resource "aws_nat_gateway" "this" {
  count = var.egress_mode == "nat" ? 1 : 0

  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.public[0].id

  tags = { Name = "${var.name_prefix}-nat" }

  depends_on = [aws_internet_gateway.this]
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.name_prefix}-private-rt" }
}

resource "aws_route" "private_nat" {
  count = var.egress_mode == "nat" ? 1 : 0

  route_table_id         = aws_route_table.private.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[0].id
}

resource "aws_route_table_association" "private" {
  count = length(aws_subnet.private)

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# --- S3 gateway endpoint: free, and keeps S3 traffic off the NAT gateway ---

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  tags = { Name = "${var.name_prefix}-s3-gateway" }
}

# --- SSM interface endpoints (egress_mode = "endpoints"). COST FLAG: ~$0.01/hr per endpoint per AZ. ---

resource "aws_security_group" "endpoints" {
  count = var.egress_mode == "endpoints" ? 1 : 0

  name_prefix = "${var.name_prefix}-vpce-"
  description = "SSM interface endpoints: HTTPS from the workload security group only"
  vpc_id      = aws_vpc.this.id

  tags = { Name = "${var.name_prefix}-vpce-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_workload" {
  count = var.egress_mode == "endpoints" ? 1 : 0

  security_group_id            = aws_security_group.endpoints[0].id
  description                  = "HTTPS from workload"
  referenced_security_group_id = aws_security_group.workload.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_endpoint" "ssm" {
  for_each = var.egress_mode == "endpoints" ? toset(["ssm", "ssmmessages", "ec2messages"]) : toset([])

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${local.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.private[0].id] # single AZ on purpose, to limit cost
  security_group_ids  = [aws_security_group.endpoints[0].id]
  private_dns_enabled = true

  tags = { Name = "${var.name_prefix}-vpce-${each.key}" }
}

# ---------------------------------------------------------------------------
# Security group for the workload: NO inbound rules at all (no SSH, no RDP).
# Access is through SSM Session Manager, which is an outbound-only channel.
# ---------------------------------------------------------------------------

resource "aws_security_group" "workload" {
  name_prefix = "${var.name_prefix}-workload-"
  description = "Private workload: no inbound, HTTPS-only outbound"
  vpc_id      = aws_vpc.this.id

  tags = { Name = "${var.name_prefix}-workload-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

# nat mode: SSM and package repos are public endpoints, so egress to 0.0.0.0/0 on 443 only.
#tfsec:ignore:aws-ec2-no-public-egress-sgr
#trivy:ignore:AVD-AWS-0104
resource "aws_vpc_security_group_egress_rule" "workload_https_internet" {
  count = var.egress_mode == "nat" ? 1 : 0

  security_group_id = aws_security_group.workload.id
  description       = "HTTPS to internet via NAT (SSM, package repos). Accepted finding A3."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# endpoints / none modes: egress stays inside the VPC and to S3 through the gateway endpoint.
resource "aws_vpc_security_group_egress_rule" "workload_https_vpc" {
  count = var.egress_mode == "nat" ? 0 : 1

  security_group_id = aws_security_group.workload.id
  description       = "HTTPS to VPC (interface endpoints)"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "workload_https_s3" {
  count = var.egress_mode == "nat" ? 0 : 1

  security_group_id = aws_security_group.workload.id
  description       = "HTTPS to S3 via gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---------------------------------------------------------------------------
# Network ACLs: a stateless second layer. Explicit allows only, then the implicit deny.
# ---------------------------------------------------------------------------

resource "aws_network_acl" "public" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.public[*].id

  tags = { Name = "${var.name_prefix}-public-nacl" }
}

# Return traffic for connections the NAT gateway opened to the internet.
#tfsec:ignore:aws-ec2-no-public-ingress-acl
#trivy:ignore:AVD-AWS-0105
resource "aws_network_acl_rule" "public_in_ephemeral" {
  #checkov:skip=CKV_AWS_231:Stateless NACL return-traffic rule for the NAT gateway. AWS documents 1024-65535 for NAT; the range is return traffic only and does not open RDP. Accepted finding A9.
  network_acl_id = aws_network_acl.public.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}

# HTTPS from the private subnets heading to the NAT gateway.
resource "aws_network_acl_rule" "public_in_https_from_vpc" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
  from_port      = 443
  to_port        = 443
}

resource "aws_network_acl_rule" "public_out_https" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 100
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

# Return traffic from the NAT gateway back to private instances.
resource "aws_network_acl_rule" "public_out_ephemeral_to_vpc" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 110
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
  from_port      = 1024
  to_port        = 65535
}

resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.private[*].id

  tags = { Name = "${var.name_prefix}-private-nacl" }
}

# Return traffic only, limited to the Linux ephemeral range (32768-60999) plus the rest above it.
# Nothing can open a new inbound connection to the private tier, and 22/3389 are not in range.
#tfsec:ignore:aws-ec2-no-public-ingress-acl
#trivy:ignore:AVD-AWS-0105
resource "aws_network_acl_rule" "private_in_ephemeral" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 32768
  to_port        = 65535
}

resource "aws_network_acl_rule" "private_out_https" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

# ---------------------------------------------------------------------------
# VPC Flow Logs -> CloudWatch Logs (encrypted with the audit key)
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/${var.name_prefix}/vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}

resource "aws_flow_log" "vpc" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 600

  tags = { Name = "${var.name_prefix}-vpc-flow-log" }
}
