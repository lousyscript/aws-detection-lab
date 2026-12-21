variable "aws_region" {
  description = "AWS region"
  default     = "eu-north-1"
}

variable "alert_email" {
  description = "Email address for SNS alerts"
  type        = string
}

variable "dry_run" {
  description = "If true, Lambda logs actions without revoking"
  type        = bool
  default     = true
}

variable "test_sg_name" {
  description = "Name of the test security group"
  default     = "detection-lab-test-sg"
}