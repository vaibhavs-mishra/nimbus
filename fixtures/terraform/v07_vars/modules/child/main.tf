variable "bucket_name" {
  type = string
}

resource "aws_s3_bucket" "b" {
  bucket = var.bucket_name
}
