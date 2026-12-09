variable "queue_name" {
  type    = string
  default = "default-q"
}

resource "aws_sqs_queue" "q" {
  name = var.queue_name
}
