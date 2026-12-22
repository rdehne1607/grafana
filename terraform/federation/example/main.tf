terraform {
  required_version = ">= 1.6"
  required_providers {
    restapi = {
      source  = "Mastercard/restapi"
      version = "3.0.1"
    }
  }
}
variable "grafana_url" {
  type = string
  validation {
    condition     = startswith(var.grafana_url, "https://") || startswith(var.grafana_url, "http://127.0.0.1:")
    error_message = "Use HTTPS or a local loopback test server."
  }
}
variable "username" {
  type    = string
  default = "admin"
}
variable "password" {
  type      = string
  sensitive = true
}

provider "restapi" {
  uri                  = var.grafana_url
  username             = var.username
  password             = var.password
  write_returns_object = true
  headers = {
    "Content-Type"         = "application/json"
    "X-Grafana-Federation" = "1"
  }
}

module "federation" {
  source                   = "../"
  saml_enabled             = true
  auto_login               = true
  display_name             = "Keycloak"
  request_timeout_seconds  = 300
  scim_group_roles         = {}
  scim_bulk_max_operations = 100
}
