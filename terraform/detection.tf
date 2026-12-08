# ---------------------------------------------------------------------------
# GuardDuty: threat detection from CloudTrail, VPC Flow Logs and DNS logs.
# Optional protection plans are switched off to keep credit use low.
# ---------------------------------------------------------------------------
resource "aws_guardduty_detector" "lab" {
  count                        = var.enable_guardduty ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "off" {
  for_each = var.enable_guardduty ? toset([
    "S3_DATA_EVENTS",
    "EKS_AUDIT_LOGS",
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS",
  ]) : toset([])

  detector_id = aws_guardduty_detector.lab[0].id
  name        = each.value
  status      = "DISABLED"
}

# ---------------------------------------------------------------------------
# AWS Config: records resource configuration. Security Hub CSPM controls need it.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "config" {
  count = var.enable_security_hub ? 1 : 0
  name  = "${local.name}-config"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  count      = var.enable_security_hub ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "lab" {
  count    = var.enable_security_hub ? 1 : 0
  name     = "${local.name}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "lab" {
  count          = var.enable_security_hub ? 1 : 0
  name           = "${local.name}-delivery"
  s3_bucket_name = aws_s3_bucket.logs.id
  s3_key_prefix  = "config"

  depends_on = [aws_config_configuration_recorder.lab, aws_s3_bucket_policy.logs]
}

resource "aws_config_configuration_recorder_status" "lab" {
  count      = var.enable_security_hub ? 1 : 0
  name       = aws_config_configuration_recorder.lab[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.lab]
}

# ---------------------------------------------------------------------------
# Security Hub CSPM: aggregates GuardDuty findings and runs CIS / FSBP checks.
# ---------------------------------------------------------------------------
resource "aws_securityhub_account" "lab" {
  count                     = var.enable_security_hub ? 1 : 0
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true

  depends_on = [aws_config_configuration_recorder_status.lab]
}

resource "aws_securityhub_standards_subscription" "cis" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:${local.partition}:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.lab]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:${local.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.lab]
}
