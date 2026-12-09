# Duplicate bucket names in separate Terraform resources.
# Intentionally ambiguous; do not use with live AWS.
resource "aws_s3_bucket" "one" {
  bucket = "demo-nimbus-insecure-bucket"
}
resource "aws_s3_bucket" "two" {
  bucket = "demo-nimbus-insecure-bucket"
}
