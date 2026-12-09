locals {
  stage  = var.env
  prefix = "${var.app}-${local.stage}"
  loop_a = local.loop_b
  loop_b = local.loop_a
}

# Template of a variable and a local: "web-<env>-assets".
resource "aws_s3_bucket" "assets" {
  bucket = "${local.prefix}-assets"
}

# A bare variable reference.
resource "aws_s3_bucket" "direct" {
  bucket = var.app
}

# The name embeds a variable whose value is only ever a default or a tfvars value.
resource "aws_s3_bucket" "tokened" {
  bucket = "${var.secret_token}-tok"
}

resource "aws_kms_key" "rotated" {
  description         = "rotation comes from a variable"
  enable_key_rotation = var.rotate
}

resource "aws_ecr_repository" "app" {
  name                 = "app-images"
  image_tag_mutability = var.mutability
}

# A reference cycle between locals never resolves.
resource "aws_sns_topic" "cycle" {
  name = local.loop_a
}

# A module input built from a variable.
module "child" {
  source      = "./modules/child"
  bucket_name = "${var.env}-child"
}

module "queue_ok" {
  source     = "./modules/queue"
  queue_name = "${var.env}-q"
}

# The input cannot be evaluated, so the child's default must not be used either.
module "queue_blind" {
  source     = "./modules/queue"
  queue_name = var.unresolved
}
