resource "aws_dynamodb_table" "orders" {
  name         = "nimbus-estate-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"

  attribute {
    name = "order_id"
    type = "S"
  }
}

resource "aws_kms_key" "data" {
  description             = "Nimbus estate data key"
  deletion_window_in_days = 30
}
