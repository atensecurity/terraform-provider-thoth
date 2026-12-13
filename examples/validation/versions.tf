terraform {
  required_version = ">= 1.5.0"

  required_providers {
    thoth = {
      source  = "atensecurity/thoth"
      version = ">= 0.1.9"
    }
  }
}
