package main

# Security Architecture Policy: IAM Least Privilege
# Enforces zero-trust IAM principles — no wildcard actions or resources

# Deny IAM policies with wildcard actions
deny[msg] {
  resource := input.resource.aws_iam_policy[name]
  statement := resource.policy.Statement[_]
  statement.Effect == "Allow"
  statement.Action == "*"
  msg := sprintf(
    "IAM policy '%s': wildcard Action '*' is prohibited — use least-privilege actions",
    [name]
  )
}

# Deny IAM policies with wildcard actions in array form
deny[msg] {
  resource := input.resource.aws_iam_policy[name]
  statement := resource.policy.Statement[_]
  statement.Effect == "Allow"
  statement.Action[_] == "*"
  msg := sprintf(
    "IAM policy '%s': wildcard action '*' found in Action array — specify exact actions",
    [name]
  )
}

# Deny IAM policies with wildcard resources on sensitive actions
sensitive_prefixes := {"iam:", "kms:", "secretsmanager:", "cloudtrail:", "guardduty:"}

deny[msg] {
  resource := input.resource.aws_iam_policy[name]
  statement := resource.policy.Statement[_]
  statement.Effect == "Allow"
  statement.Resource == "*"
  action := statement.Action
  prefix := sensitive_prefixes[_]
  startswith(action, prefix)
  msg := sprintf(
    "IAM policy '%s': wildcard Resource '*' used with sensitive action '%s' — scope to specific ARNs",
    [name, action]
  )
}

# Deny IAM roles without a condition on trust policy (overly permissive assume-role)
deny[msg] {
  resource := input.resource.aws_iam_role[name]
  trust := resource.assume_role_policy.Statement[_]
  trust.Effect == "Allow"
  trust.Principal == "*"
  msg := sprintf(
    "IAM role '%s': trust policy allows any principal ('*') — restrict to specific principals",
    [name]
  )
}
