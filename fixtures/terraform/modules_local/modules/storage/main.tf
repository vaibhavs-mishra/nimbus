# DEMO ONLY: bucket declared inside a local module; lacks a public access block.
resource "aws_s3_bucket" "logs" {
  bucket = "nimbus-module-logs"
}
