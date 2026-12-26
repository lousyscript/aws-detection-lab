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


resource "aws_security_group" "allow_all_IPv4" {

  name = "fixture-all-traffic-sg-${formatdate("YYYYMMDDhhmmss", timestamp())}"
  description = "Detection lab fixture: SSH open to the world"
  vpc_id = data.aws_vpc.default.id

  ingress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
  
  tags = {
    Name    = "fixture-all-traffic-sg"
    Fixture = "all-traffic-sg"
  }
}

output "sg_id" {
  value = aws_security_group.allow_all_IPv4.id
}
