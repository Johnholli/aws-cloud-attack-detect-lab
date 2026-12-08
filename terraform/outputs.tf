output "instance_id" {
  description = "Use with: aws ssm start-session --target <id>"
  value       = aws_instance.host.id
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}

output "dev_user" {
  value = aws_iam_user.dev.name
}

output "trail_name" {
  value = aws_cloudtrail.lab.name
}

output "posture" {
  value = var.posture
}

output "remediation_functions" {
  value = { for k, f in aws_lambda_function.remediate : k => f.function_name }
}

output "guardduty_detector_id" {
  value = try(aws_guardduty_detector.lab[0].id, null)
}
