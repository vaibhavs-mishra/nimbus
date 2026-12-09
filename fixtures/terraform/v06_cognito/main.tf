resource "aws_cognito_user_pool" "main" {
  name = "app-users"

  password_policy {
    minimum_length    = 8
    require_lowercase = false
    require_uppercase = true
  }
}
