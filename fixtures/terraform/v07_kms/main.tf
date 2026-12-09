# Synthetic root for the parameterized KMS rules (CWL-KMS, CT-KMS, DDB-KMS). Demonstration only: do not apply.

resource "aws_cloudwatch_log_group" "app" {
  name              = "/nimbus/app"
  retention_in_days = 365
}

resource "aws_cloudtrail" "main" {
  name                       = "nimbus-trail"
  s3_bucket_name             = "nimbus-trail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_dynamodb_table" "orders" {
  name         = "nimbus-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  server_side_encryption {
    enabled = false
  }
}
