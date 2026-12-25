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

data "aws_vpc" "default" {
  default = true
}

resource "aws_security_group" "open_ssh" {
  name        = "fixture-public-sg-${formatdate("YYYYMMDDhhmmss", timestamp())}"
  description = "Detection lab fixture: SSH open to the world"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "fixture-public-sg"
    Fixture = "public-sg"
  }
}

output "sg_id" {
  value = aws_security_group.open_ssh.id
}