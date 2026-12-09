terraform {
  required_version = ">= 1.5"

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

# Account-level settings: the IMDS defaults and the EBS snapshot public-sharing block are
# intentionally NOT declared; Nimbus proposes new resources for them.
resource "aws_s3_account_public_access_block" "main" {
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "b" {
  bucket = "cfxv4-123456789012-b"
}

resource "aws_elb" "classic" {
  name                      = "cfxv4-elb"
  availability_zones        = ["us-east-1a"]
  cross_zone_load_balancing = false
  connection_draining       = false
  desync_mitigation_mode    = "monitor"

  listener {
    instance_port     = 80
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}

resource "aws_lb" "app" {
  name                       = "cfxv4-alb"
  load_balancer_type         = "application"
  internal                   = true
  subnets                    = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0bbbbbbbbbbbbbbb2"]
  desync_mitigation_mode     = "monitor"
  drop_invalid_header_fields = false
}

resource "aws_db_instance" "app" {
  identifier                          = "cfxv4-app"
  engine                              = "postgres"
  instance_class                      = "db.t4g.micro"
  allocated_storage                   = 20
  username                            = "cfx_admin"
  manage_master_user_password         = true
  skip_final_snapshot                 = true
  iam_database_authentication_enabled = false
  backup_retention_period             = 1
}

resource "aws_elasticache_replication_group" "rg" {
  replication_group_id       = "cfxv4-rg"
  description                = "Nimbus v0.4 validation"
  engine                     = "redis"
  node_type                  = "cache.t4g.micro"
  num_cache_clusters         = 1
  snapshot_retention_limit   = 0
  auto_minor_version_upgrade = false
  automatic_failover_enabled = false
}
