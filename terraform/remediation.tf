# ---------------------------------------------------------------------------
# Alerting: one SNS topic, email subscription (confirm the email AWS sends).
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridge"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

# The AWS-managed SNS key does not let EventBridge publish, so the GuardDuty
# notify rule goes through this second, unencrypted topic. Lab trade-off; see README.
resource "aws_sns_topic" "findings" {
  name = "${local.name}-guardduty-findings"
}

resource "aws_sns_topic_subscription" "findings_email" {
  topic_arn = aws_sns_topic.findings.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic_policy" "findings" {
  arn = aws_sns_topic.findings.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridge"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.findings.arn
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

# ---------------------------------------------------------------------------
# Remediation Lambdas: one function per response, each with its own least-privilege role.
# ---------------------------------------------------------------------------
locals {
  remediations = {
    reenable_cloudtrail = {
      description = "Restarts a CloudTrail trail after StopLogging or an event selector change"
      statements = [
        {
          Effect   = "Allow"
          Action   = ["cloudtrail:StartLogging", "cloudtrail:GetTrailStatus", "cloudtrail:GetTrail"]
          Resource = "arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"
        },
      ]
    }

    s3_lockdown = {
      description = "Removes bucket policies that grant access to the public or another account"
      statements = [
        {
          Effect = "Allow"
          Action = [
            "s3:GetBucketPolicy",
            "s3:DeleteBucketPolicy",
            "s3:PutBucketPublicAccessBlock",
            "s3:GetBucketPublicAccessBlock",
          ]
          Resource = "arn:${local.partition}:s3:::*"
        },
      ]
    }

    iam_quarantine = {
      description = "Quarantines new admin users and deactivates access keys created for someone else"
      statements = [
        {
          Effect   = "Allow"
          Action   = ["iam:UpdateAccessKey", "iam:ListAccessKeys", "iam:TagUser", "iam:GetUser"]
          Resource = "arn:${local.partition}:iam::${local.account_id}:user/*"
        },
        {
          # Can attach exactly one policy: AWSDenyAll. Nothing else.
          Effect    = "Allow"
          Action    = "iam:AttachUserPolicy"
          Resource  = "arn:${local.partition}:iam::${local.account_id}:user/*"
          Condition = { ArnEquals = { "iam:PolicyARN" = "arn:${local.partition}:iam::aws:policy/AWSDenyAll" } }
        },
      ]
    }

    revoke_role_sessions = {
      description = "Revokes all active sessions of a role whose credentials GuardDuty saw used outside AWS"
      statements = [
        {
          Effect = "Allow"
          Action = ["iam:PutRolePolicy", "iam:GetInstanceProfile"]
          Resource = [
            "arn:${local.partition}:iam::${local.account_id}:role/*",
            "arn:${local.partition}:iam::${local.account_id}:instance-profile/*",
          ]
        },
      ]
    }
  }
}

data "archive_file" "lambda" {
  for_each    = local.remediations
  type        = "zip"
  source_file = "${path.module}/../lambda/${each.key}/handler.py"
  output_path = "${path.module}/build/${each.key}.zip"
}

resource "aws_iam_role" "lambda" {
  for_each = local.remediations
  name     = "${local.name}-${replace(each.key, "_", "-")}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "lambda" {
  for_each = local.remediations
  name     = "remediate"
  role     = aws_iam_role.lambda[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(each.value.statements, [
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda[each.key].arn}:*"
      },
    ])
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  for_each          = local.remediations
  name              = "/aws/lambda/${local.name}-${replace(each.key, "_", "-")}"
  retention_in_days = 7
}

resource "aws_lambda_function" "remediate" {
  for_each         = local.remediations
  function_name    = "${local.name}-${replace(each.key, "_", "-")}"
  description      = each.value.description
  role             = aws_iam_role.lambda[each.key].arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda[each.key].output_path
  source_code_hash = data.archive_file.lambda[each.key].output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = {
      ALERT_TOPIC_ARN      = aws_sns_topic.alerts.arn
      PROTECTED_PRINCIPALS = join(",", var.protected_principals)
      DRY_RUN              = "false"
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda]
}

# ---------------------------------------------------------------------------
# EventBridge rules (default bus). CloudTrail delivers management API calls here.
# ---------------------------------------------------------------------------
locals {
  rules = {
    cloudtrail_tamper = {
      target = "reenable_cloudtrail"
      pattern = {
        source        = ["aws.cloudtrail"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["cloudtrail.amazonaws.com"]
          eventName   = ["StopLogging", "PutEventSelectors", "UpdateTrail", "DeleteTrail"]
        }
      }
    }

    s3_policy_change = {
      target = "s3_lockdown"
      pattern = {
        source        = ["aws.s3"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["s3.amazonaws.com"]
          # PutBucketPublicAccessBlock is left out on purpose: the Lambda calls it, and
          # matching it would make the function trigger itself in a loop.
          eventName = ["PutBucketPolicy", "PutBucketAcl", "DeleteBucketPublicAccessBlock"]
        }
      }
    }

    iam_persistence = {
      target = "iam_quarantine"
      pattern = {
        source        = ["aws.iam"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["iam.amazonaws.com"]
          eventName   = ["AttachUserPolicy", "PutUserPolicy", "CreateAccessKey", "AddUserToGroup"]
        }
      }
    }

    credential_exfiltration = {
      target = "revoke_role_sessions"
      pattern = {
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail = {
          type = [{ prefix = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration" }]
        }
      }
    }
  }
}

resource "aws_cloudwatch_event_rule" "remediate" {
  for_each      = local.rules
  name          = "${local.name}-${replace(each.key, "_", "-")}"
  description   = "Routes ${each.key} events to ${each.value.target}"
  event_pattern = jsonencode(each.value.pattern)
}

resource "aws_cloudwatch_event_target" "remediate" {
  for_each = local.rules
  rule     = aws_cloudwatch_event_rule.remediate[each.key].name
  arn      = aws_lambda_function.remediate[each.value.target].arn
}

resource "aws_lambda_permission" "events" {
  for_each      = local.rules
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate[each.value.target].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.remediate[each.key].arn
}

# Every GuardDuty finding of medium severity or higher goes to email as a readable line.
resource "aws_cloudwatch_event_rule" "guardduty_notify" {
  name        = "${local.name}-guardduty-notify"
  description = "GuardDuty findings with severity >= 4 to email"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 4] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_notify" {
  rule = aws_cloudwatch_event_rule.guardduty_notify.name
  arn  = aws_sns_topic.findings.arn

  input_transformer {
    input_paths = {
      type     = "$.detail.type"
      severity = "$.detail.severity"
      title    = "$.detail.title"
      region   = "$.region"
      id       = "$.detail.id"
    }
    input_template = "\"GuardDuty <severity> | <type> | <title> | https://console.aws.amazon.com/guardduty/home?region=<region>#/findings?search=id%3D<id>\""
  }
}
