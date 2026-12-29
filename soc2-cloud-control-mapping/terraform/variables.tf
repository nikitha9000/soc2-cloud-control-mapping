variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project identifier"
  type        = string
  default     = "soc2-cloud-lab"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "dev"
}
