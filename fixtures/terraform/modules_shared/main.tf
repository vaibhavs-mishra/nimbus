# DEMO ONLY: synthetic root that instantiates the same local module twice.
provider "aws" {
  region = "eu-west-1"
}

module "orders" {
  source     = "./modules/db"
  identifier = "nimbus-orders"
}

module "billing" {
  source     = "./modules/db"
  identifier = "nimbus-billing"
}
