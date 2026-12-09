variable "env" {
  type    = string
  default = "dev"
}

variable "app" {
  default = "web"
}

variable "rotate" {
  type    = bool
  default = false
}

variable "mutability" {
  type    = string
  default = "MUTABLE"
}

variable "secret_token" {
  type    = string
  default = "unset"
}

variable "unresolved" {
  type = string
}
