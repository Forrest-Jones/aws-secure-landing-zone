provider "aws" {
  region = var.region

  # Credentials are never set here. Use short-lived credentials only:
  # AWS IAM Identity Center (aws sso login) or an assumed role. No static keys.
  default_tags {
    tags = {
      Project   = var.name_prefix
      ManagedBy = "terraform"
      Repo      = "Forrest-Jones/aws-secure-landing-zone"
    }
  }
}
