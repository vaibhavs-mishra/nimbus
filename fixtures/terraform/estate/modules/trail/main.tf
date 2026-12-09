variable "bucket_name" {
  type        = string
  description = "Bucket that receives CloudTrail log files."
}

resource "aws_cloudtrail" "this" {
  name                          = "nimbus-estate-trail"
  s3_bucket_name                = var.bucket_name
  include_global_service_events = true
}
