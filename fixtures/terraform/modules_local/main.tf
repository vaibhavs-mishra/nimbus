# DEMO ONLY: synthetic root that instantiates one local module once.
provider "aws" {
  region = "eu-west-1"
}

module "storage" {
  source = "./modules/storage"
}

module "registry" {
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "4.1.2"
}
