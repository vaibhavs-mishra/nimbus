terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# A deliberately insecure scratch estate for a real Nimbus validation run. Everything is free or nearly free.

resource "aws_s3_bucket" "assets" {
  bucket        = "cfxv6-assets-7k2q9"
  force_destroy = true
}

resource "aws_sqs_queue" "jobs" {
  name                    = "cfxv6-jobs"
  sqs_managed_sse_enabled = false
}

resource "aws_cloudwatch_log_group" "app" {
  name = "/cfxv6/app"
}

resource "aws_dynamodb_table" "orders" {
  name         = "cfxv6-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"

  attribute {
    name = "order_id"
    type = "S"
  }
}

resource "aws_kms_key" "data" {
  description             = "cfxv6 scratch key"
  deletion_window_in_days = 7
}

resource "aws_ecr_repository" "app" {
  name = "cfxv6-app"
}

resource "aws_sns_topic" "alerts" {
  name = "cfxv6-alerts"
}

resource "aws_cognito_user_pool" "users" {
  name = "cfxv6-users"

  password_policy {
    minimum_length    = 8
    require_lowercase = false
    require_uppercase = false
    require_numbers   = false
    require_symbols   = false
  }
}

resource "aws_vpc" "main" {
  cidr_block = "10.66.0.0/16"
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.66.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_network_interface" "probe" {
  subnet_id = aws_subnet.public.id
}

resource "aws_iam_role" "build" {
  name = "cfxv6-build"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "codebuild.amazonaws.com" }
    }]
  })
}

resource "aws_codebuild_project" "build" {
  name         = "cfxv6-build"
  service_role = aws_iam_role.build.arn

  artifacts {
    type = "NO_ARTIFACTS"
  }

  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/standard:7.0"
    type         = "LINUX_CONTAINER"
  }

  source {
    type      = "NO_SOURCE"
    buildspec = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo cfxv6\n"
  }

  logs_config {
    cloudwatch_logs {
      status = "DISABLED"
    }

    s3_logs {
      status              = "ENABLED"
      location            = "cfxv6-assets-7k2q9/build-logs"
      encryption_disabled = true
    }
  }
}
