terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-north-1"
}


resource "aws_iam_role" "fixture_loose_trust_policy" {
  name = "fixture-loose-trust-role-${formatdate("YYYYMMDDhhmmss", timestamp())}"


  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
			AWS = "arn:aws:iam::090369080643:root"
			}
      },
    ]
  })

}
