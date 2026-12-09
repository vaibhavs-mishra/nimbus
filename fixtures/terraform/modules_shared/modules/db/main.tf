# DEMO ONLY: one module directory evaluated by two module instances.
variable "identifier" {
  type = string
}

resource "aws_db_instance" "this" {
  identifier          = var.identifier
  deletion_protection = false
}
