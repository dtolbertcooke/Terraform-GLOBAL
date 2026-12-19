terraform {
  backend "s3" {
    bucket       = "state-bucket-global-30f5ecc849"
    key          = "global-backend/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
