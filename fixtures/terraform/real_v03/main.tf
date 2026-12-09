terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.74.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# --- S3 ---------------------------------------------------------------
resource "aws_s3_bucket" "data" {
  bucket        = "cfxv3-123456789012-data"
  force_destroy = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket" "plain" {
  bucket        = "cfxv3-123456789012-plain"
  force_destroy = true
}

# --- Data services ----------------------------------------------------
resource "aws_dynamodb_table" "orders" {
  name         = "cfxv3-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/cfxv3/app"
  retention_in_days = 7
}

resource "aws_sqs_queue" "jobs" {
  name                    = "cfxv3-jobs"
  sqs_managed_sse_enabled = false
}

resource "aws_ecr_repository" "app" {
  name = "cfxv3-app"

  image_scanning_configuration {
    scan_on_push = false
  }
}

# --- CloudTrail -------------------------------------------------------
resource "aws_s3_bucket" "trail" {
  bucket        = "cfxv3-123456789012-trail"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = "arn:aws:s3:::cfxv3-123456789012-trail"
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "arn:aws:s3:::cfxv3-123456789012-trail/AWSLogs/123456789012/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
    ]
  })
}

resource "aws_cloudtrail" "main" {
  name           = "cfxv3"
  s3_bucket_name = aws_s3_bucket.trail.id
  enable_logging = false

  depends_on = [aws_s3_bucket_policy.trail]
}

# --- Network / compute ------------------------------------------------
data "aws_subnets" "default" {
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

resource "aws_lb" "app" {
  name               = "cfxv3-alb"
  load_balancer_type = "application"
  subnets            = slice(sort(data.aws_subnets.default.ids), 0, 2)
}

data "aws_ssm_parameter" "ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "web" {
  ami               = data.aws_ssm_parameter.ami.value
  instance_type     = "t3.micro"
  availability_zone = "us-east-1a"

  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 1
  type              = "gp3"
  encrypted         = false
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.web.id
}

# --- RDS --------------------------------------------------------------
resource "aws_db_instance" "app" {
  identifier                  = "cfxv3-app"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "cfx_admin"
  manage_master_user_password = true
  publicly_accessible         = true
  auto_minor_version_upgrade  = false
  backup_retention_period     = 0
  storage_encrypted           = false
  skip_final_snapshot         = true
}
