# Adopt existing IAM policies
import {
  to = aws_iam_policy.terraform_backend_storage
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-backend-storage"
}

import {
  to = aws_iam_policy.terraform_networking
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-networking"
}

import {
  to = aws_iam_policy.terraform_compute_serverless
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-compute-serverless"
}

import {
  to = aws_iam_policy.terraform_containers_and_eks
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-containers-and-eks"
}

import {
  to = aws_iam_policy.terraform_iam_and_observability
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-iam-and-observability"
}

import {
  to = aws_iam_policy.terraform_global_admin
  id = "arn:aws:iam::${var.aws_account_id}:policy/terraform-global-admin"
}

# Adopt existing OIDC provider & global role
import {
  to = module.github-oidc-dev.aws_iam_openid_connect_provider.this[0]
  id = "arn:aws:iam::${var.aws_account_id}:oidc-provider/githubusercontent.com"
}

import {
  to = module.github-oidc-global.aws_iam_role.this[0]
  id = "github-oidc-role-global"
}
