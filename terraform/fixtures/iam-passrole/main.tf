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

resource "aws_iam_role" "fixture_passrole_target_role" {
  name = "fixture-passrole-target-role-${formatdate("YYYYMMDDhhmmss", timestamp())}"


  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Sid    = ""
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      },
    ]
  })

}

resource "aws_iam_policy" "fixture_passrole_policy" {
  name        = "fixture-passrole-policy-${formatdate("YYYYMMDDhhmmss", timestamp())}"
  path        = "/"
  description = "My test fixture passrole policy for iam PassRole"


  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = ["iam:PassRole"]
        Effect   = "Allow"
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_user" "fixture_passrole_user" {
  name = "fixture-passrole-user-${formatdate("YYYYMMDDhhmmss", timestamp())}"

}

resource "aws_iam_user_policy_attachment" "passrole" {
  user       = aws_iam_user.fixture_passrole_user.name
  policy_arn = aws_iam_policy.fixture_passrole_policy.arn
}


