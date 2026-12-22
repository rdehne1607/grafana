terraform {
  required_version = ">= 1.6"
  required_providers {
    restapi = {
      source  = "Mastercard/restapi"
      version = "~> 3.0"
    }
  }
}

variable "saml_enabled" {
  description = "Accept new SAML sign-ins. Single logout stays available."
  type        = bool
  default     = true
}
variable "auto_login" {
  description = "Redirect unauthenticated browsers to the identity provider."
  type        = bool
  default     = true
}
variable "display_name" {
  type    = string
  default = "Keycloak"
  validation {
    condition     = length(trimspace(var.display_name)) > 0 && length(var.display_name) <= 64
    error_message = "Choose a sign-in label of up to 64 bytes."
  }
}
variable "request_timeout_seconds" {
  type    = number
  default = 300
  validation {
    condition     = floor(var.request_timeout_seconds) == var.request_timeout_seconds && var.request_timeout_seconds >= 60 && var.request_timeout_seconds <= 600
    error_message = "Use an integer from 60 through 600."
  }
}
variable "scim_bulk_max_operations" {
  type        = number
  default     = 100
  description = "Maximum operations per SCIM Bulk request. Zero disables bulk provisioning."
  validation {
    condition     = floor(var.scim_bulk_max_operations) == var.scim_bulk_max_operations && var.scim_bulk_max_operations >= 0 && var.scim_bulk_max_operations <= 100
    error_message = "Choose an integer from 0 through 100."
  }
}
variable "scim_group_roles" {
  type        = map(string)
  description = "Role limits by pinned group name. Omit a group to use its deployment maximum."
  default     = {}
  validation {
    condition     = alltrue([for v in values(var.scim_group_roles) : contains(["Disabled", "Viewer", "Editor", "Admin"], v)])
    error_message = "Choose Disabled, Viewer, Editor or Admin. The server also checks each group's maximum."
  }
}

locals {
  path = "/api/admin/federation"
}
resource "restapi_object" "policy" {
  path           = local.path
  object_id      = "current"
  create_method  = "PUT"
  read_path      = local.path
  update_path    = local.path
  destroy_path   = local.path
  update_method  = "PUT"
  destroy_method = "DELETE"
  data = jsonencode({
    saml_enabled             = var.saml_enabled
    auto_login               = var.auto_login
    display_name             = trimspace(var.display_name)
    request_timeout_seconds  = var.request_timeout_seconds
    scim_group_roles         = var.scim_group_roles
    scim_bulk_max_operations = var.scim_bulk_max_operations
  })
}
