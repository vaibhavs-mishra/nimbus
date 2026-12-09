# Nimbus demo estate: a synthetic multi-file root covering the v0.2 rule catalog.
# DEMO ONLY: never apply this configuration to a real AWS account.
terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

module "trail" {
  source = "./modules/trail"

  bucket_name = aws_s3_bucket.reports.id
}
