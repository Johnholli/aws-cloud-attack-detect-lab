variable "region" {
  description = "Must be us-east-1: IAM is a global service and its CloudTrail events only reach EventBridge in us-east-1."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "Use us-east-1 so the IAM auto-remediation rules receive events."
  }
}

variable "project" {
  description = "Name prefix for every resource."
  type        = string
  default     = "attack-detect-lab"
}

variable "owner" {
  description = "Your GitHub handle, used only in tags."
  type        = string
  default     = "Johnholli"
}

variable "alert_email" {
  description = "Email that receives SNS alerts. You must click the confirmation link AWS sends."
  type        = string
}

variable "protected_principals" {
  description = "IAM user names the remediation Lambdas must never touch (your own admin user). Prevents locking yourself out."
  type        = list(string)
}

variable "posture" {
  description = "weak = deliberately misconfigured baseline for the 'before' Prowler scan. hardened = fixes applied for the 'after' scan."
  type        = string
  default     = "weak"

  validation {
    condition     = contains(["weak", "hardened"], var.posture)
    error_message = "posture must be \"weak\" or \"hardened\"."
  }
}

variable "enable_guardduty" {
  description = "GuardDuty bills per GB of logs analyzed (draws Free Plan credits). Set false if you already run GuardDuty in this region."
  type        = bool
  default     = true
}

variable "enable_security_hub" {
  description = "Security Hub CSPM + AWS Config. Bills per check and per configuration item (draws Free Plan credits)."
  type        = bool
  default     = true
}

variable "instance_type" {
  description = "Free Plan eligible types include t3.micro and t4g.micro (t4g needs an arm64 AMI)."
  type        = string
  default     = "t3.micro"
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}
