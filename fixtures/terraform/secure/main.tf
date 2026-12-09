# Fixture with an already-managed public access block.
# No AWS account or deployment needed for testing.
resource "aws_s3_bucket" "demo" {
  bucket = "demo-nimbus-insecure-bucket"
}

resource "aws_s3_bucket_public_access_block" "existing" {
  bucket                  = aws_s3_bucket.demo.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
