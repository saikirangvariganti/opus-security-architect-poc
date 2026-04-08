variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "eu-west-2"
}

variable "aws_account_id" {
  description = "AWS account ID (used in resource policies)"
  type        = string
  default     = "123456789012"
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "poc"
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default = {
    ManagedBy      = "Terraform"
    Environment    = "poc"
    Classification = "INTERNAL"
    Project        = "opus-security-architect"
  }
}
