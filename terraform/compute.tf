# One small Amazon Linux 2023 host. Managed through SSM Session Manager, so it has no SSH key.

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_iam_role" "host" {
  name = "${local.name}-host"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "host_ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "host" {
  name = "${local.name}-host"
  role = aws_iam_role.host.name
}

# Egress-only security group used in both modes.
resource "aws_security_group" "host" {
  name        = "${local.name}-host"
  description = "Lab host: HTTPS egress only, no inbound"
  vpc_id      = aws_vpc.lab.id

  egress {
    description = "HTTPS for SSM, package repos and updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTP for dnf mirrors"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${local.name}-host" }
}

# WEAK MODE ONLY: SSH open to the world. The host has no key pair, so nobody can log in,
# but internet scanners will find the port. That is the point: GuardDuty and Prowler flag it.
resource "aws_security_group" "weak_ssh" {
  count       = local.hardened ? 0 : 1
  name        = "${local.name}-weak-ssh"
  description = "DELIBERATELY INSECURE lab finding: SSH from anywhere"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "Insecure on purpose (removed in hardened mode)"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${local.name}-weak-ssh" }
}

resource "aws_instance" "host" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  associate_public_ip_address = true # needed to reach SSM without paid VPC endpoints or NAT
  iam_instance_profile        = aws_iam_instance_profile.host.name
  vpc_security_group_ids = concat(
    [aws_security_group.host.id],
    aws_security_group.weak_ssh[*].id,
  )

  # Weak mode allows IMDSv1 (SSRF credential theft risk). Hardened requires IMDSv2.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = local.hardened ? "required" : "optional"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = local.hardened
  }

  monitoring = false # detailed monitoring costs extra

  tags = { Name = "${local.name}-host" }

  lifecycle {
    ignore_changes = [ami]
  }
}
