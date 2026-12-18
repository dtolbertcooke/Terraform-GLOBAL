variable "region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}
variable "state_bucket_name" {
  description = "Name of the S3 bucket for Terraform state"
  type        = string
  default     = "state-bucket"
}
variable "lambda_code_bucket" {
  description = "The S3 bucket for lambda code zip files"
  type        = string
  default     = "lambda-code-bucket"
}
variable "environment" {
  description = "Environment (dev, test, prod) for resources"
  type        = string
  default     = "global-infra"
}
variable "aws_account_id" {
  description = "AWS account ID"
  type        = string
}
