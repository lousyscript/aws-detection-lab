output "test_sg_id" {
  value = aws_security_group.test_sg.id
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "eventbridge_rule_arn" {
  value = aws_cloudwatch_event_rule.ssh_open.arn
}

output "lambda_name" {
  value = aws_lambda_function.auto_close.function_name
}