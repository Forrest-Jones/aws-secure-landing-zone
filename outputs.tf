output "instance_id" {
  description = "Workload instance id (private subnet, no SSH)."
  value       = aws_instance.workload.id
}

output "ssm_start_session_command" {
  description = "Connect with Session Manager (needs the AWS CLI and the Session Manager plugin)."
  value       = "aws ssm start-session --target ${aws_instance.workload.id} --region ${local.region}"
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}

output "audit_bucket" {
  value = aws_s3_bucket.audit.id
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "next_step" {
  value = "Check ${var.alert_email} and click the SNS confirmation link, otherwise no alert emails are delivered."
}

output "vpc_id" {
  description = "VPC id (used by the attack-simulation steps in the README)."
  value       = aws_vpc.this.id
}
