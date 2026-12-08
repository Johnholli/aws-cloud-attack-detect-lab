# Hand-built VPC: one public subnet (lab host) and one private subnet (room to grow).
# No NAT gateway on purpose: it costs about $1 a day. The host reaches Systems
# Manager over the internet gateway, so no inbound port is needed to manage it.

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${local.name}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${local.name}-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1) # 10.20.1.0/24
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false # the instance asks for its own public IP explicitly

  tags = { Name = "${local.name}-public-a", Tier = "public" }
}

resource "aws_subnet" "private" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 11) # 10.20.11.0/24
  availability_zone = data.aws_availability_zones.available.names[0]

  tags = { Name = "${local.name}-private-a", Tier = "private" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "${local.name}-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Private subnet: local routes only, no path to the internet.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${local.name}-private-rt" }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# VPC Flow Logs to S3 (cheaper than CloudWatch Logs). Stratus can try to delete these
# with aws.defense-evasion.vpc-remove-flow-logs.
resource "aws_flow_log" "lab" {
  vpc_id               = aws_vpc.lab.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.logs.arn}/vpc-flow-logs/"

  tags = { Name = "${local.name}-flow-logs" }

  depends_on = [aws_s3_bucket_policy.logs]
}

# CIS 5.4: the default security group should allow nothing. Fixed only in hardened mode.
resource "aws_default_security_group" "lab" {
  count  = local.hardened ? 1 : 0
  vpc_id = aws_vpc.lab.id
  # No ingress or egress blocks = all rules removed.
  tags = { Name = "${local.name}-default-sg-locked" }
}
