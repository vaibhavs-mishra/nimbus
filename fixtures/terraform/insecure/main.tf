terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

# Intentionally lacks a bucket-level public access block.
# DEMO ONLY: Do not apply this configuration to a real AWS account.
resource "aws_s3_bucket" "demo" {
  bucket = "demo-nimbus-insecure-bucket"
}
