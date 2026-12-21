data "aws_caller_identity" "current" {}

# 1. Test Security Group
resource "aws_security_group" "test_sg" {
  name        = var.test_sg_name
  description = "Detection lab test SG for auto-remediation"
  vpc_id      = data.aws_vpc.default.id

  tags = {
    Name           = var.test_sg_name
    AutoRemediate  = "true"
    Project        = "aws-detection-lab"
  }
}

data "aws_vpc" "default" {
  default = true
}

# 2. SNS Topic + Subscription
resource "aws_sns_topic" "alerts" {
  name = "detection-lab-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# 3. EventBridge Rule (numeric [22] ports)
resource "aws_cloudwatch_event_rule" "ssh_open" {
  name        = "ssh-open-to-world"
  description = "Detect SSH opened to 0.0.0.0/0"
  event_bus_name = "default"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
      requestParameters = {
        ipPermissions = {
          items = {
            fromPort = [22]
            toPort   = [22]
            ipRanges = {
              items = {
                cidrIp = ["0.0.0.0/0"]
              }
            }
          }
        }
      }
    }
  })
}

# 4. EventBridge Targets
resource "aws_cloudwatch_event_target" "sns_target" {
  rule      = aws_cloudwatch_event_rule.ssh_open.name
  target_id = "sns-alert"
  arn       = aws_sns_topic.alerts.arn
}

resource "aws_cloudwatch_event_target" "lambda_target" {
  rule      = aws_cloudwatch_event_rule.ssh_open.name
  target_id = "lambda-auto-close"
  arn       = aws_lambda_function.auto_close.arn
}

# 5. IAM Role for Lambda
resource "aws_iam_role" "lambda_role" {
  name = "detection-lab-remediate-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "lambda_policy" {
  name = "detection-lab-remediate-policy"
  role = aws_iam_role.lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:*"
      }
    ]
  })
}

# 6. CloudWatch Log Group
resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/ssh-open-auto-close"
  retention_in_days = 7
}

# 7. Lambda Function
resource "aws_lambda_function" "auto_close" {
  function_name = "ssh-open-auto-close"
  role          = aws_iam_role.lambda_role.arn
  handler       = "ssh_open_auto_close.lambda_handler"
  runtime       = "python3.12"
  timeout       = 10
  filename      = "lambda.zip"

  environment {
    variables = {
      DRY_RUN = var.dry_run ? "true" : "false"
    }
  }
}

# 8. Allow EventBridge to invoke Lambda
resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.auto_close.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.ssh_open.arn
}