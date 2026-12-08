# Deliberately weak targets ("before") and their fixes ("after").
# Flip var.posture from "weak" to "hardened", apply, and re-run Prowler.

# ---------------------------------------------------------------------------
# A "developer" IAM user with far too much access. Terraform never creates an
# access key for it, so no secret ever lands in state. You create one by hand
# in the leaked-key scenario (docs/runbooks/03-backdoor-access-key.md).
# ---------------------------------------------------------------------------
resource "aws_iam_user" "dev" {
  name          = "${local.name}-dev-user"
  force_destroy = true
  tags          = { Scenario = "overprivileged-user" }
}

resource "aws_iam_user_policy" "dev" {
  name = "dev-access"
  user = aws_iam_user.dev.name

  policy = local.hardened ? jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadOnlyLabData"
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
    }]
    }) : jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WayTooBroad"
      Effect   = "Allow"
      Action   = ["s3:*", "ec2:*", "iam:List*", "iam:Get*"]
      Resource = "*"
    }]
  })
}

# ---------------------------------------------------------------------------
# A "customer data" bucket. Weak: no versioning, no TLS enforcement, no explicit
# public access block. (New buckets still block public access by default, which
# AWS turned on in 2023, so the weak bucket is not actually exposed.)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "data" {
  bucket        = "${local.name}-data-${local.account_id}"
  force_destroy = true
  tags          = { Scenario = "data-bucket", DataClass = "fake-sample-data" }
}

resource "aws_s3_object" "sample" {
  bucket  = aws_s3_bucket.data.id
  key     = "customers/sample.csv"
  content = "id,name,email\n1,Test User,test@example.com\n2,Demo User,demo@example.com\n"
}

resource "aws_s3_bucket_public_access_block" "data" {
  count                   = local.hardened ? 1 : 0
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = local.hardened ? "Enabled" : "Disabled"
  }
}

resource "aws_s3_bucket_policy" "data_tls" {
  count  = local.hardened ? 1 : 0
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.data]
}

# ---------------------------------------------------------------------------
# Account-level fixes (hardened mode). scripts/teardown.sh removes these from
# state before destroy, so they STAY ON in your account after the lab is gone.
# ---------------------------------------------------------------------------
resource "aws_iam_account_password_policy" "strict" {
  count                          = local.hardened ? 1 : 0
  minimum_password_length        = 14 # CIS 1.8
  password_reuse_prevention      = 24 # CIS 1.9
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
}

resource "aws_ebs_encryption_by_default" "on" {
  count   = local.hardened ? 1 : 0
  enabled = true # CIS 2.2.1
}

resource "aws_s3_account_public_access_block" "on" {
  count                   = local.hardened ? 1 : 0
  block_public_acls       = true # CIS 2.1.4
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# IAM Access Analyzer, account zone of trust (CIS 1.20). External access analysis is free.
resource "aws_accessanalyzer_analyzer" "account" {
  count         = local.hardened ? 1 : 0
  analyzer_name = "${local.name}-analyzer"
  type          = "ACCOUNT"
}
