package main

# Security Architecture Policy: Encryption Required
# All data stores must use KMS encryption at rest — no default SSE or unencrypted resources

# S3: require KMS (aws:kms) — reject AES256 default SSE
deny[msg] {
  resource := input.resource.aws_s3_bucket_server_side_encryption_configuration[name]
  rule := resource.rule
  algo := rule.apply_server_side_encryption_by_default.sse_algorithm
  algo != "aws:kms"
  msg := sprintf(
    "S3 bucket encryption '%s': SSE algorithm must be 'aws:kms', got '%s'",
    [name, algo]
  )
}

# S3: reject buckets without encryption configuration entirely
deny[msg] {
  resource := input.resource.aws_s3_bucket[name]
  not input.resource.aws_s3_bucket_server_side_encryption_configuration[name]
  msg := sprintf(
    "S3 bucket '%s': no encryption configuration found — aws_s3_bucket_server_side_encryption_configuration required",
    [name]
  )
}

# RDS: require storage_encrypted = true
deny[msg] {
  resource := input.resource.aws_db_instance[name]
  not resource.storage_encrypted
  msg := sprintf(
    "RDS instance '%s': storage_encrypted must be true",
    [name]
  )
}

# RDS: require KMS key ID (not default encryption)
deny[msg] {
  resource := input.resource.aws_db_instance[name]
  resource.storage_encrypted == true
  not resource.kms_key_id
  msg := sprintf(
    "RDS instance '%s': kms_key_id must be set — default RDS encryption key is not acceptable",
    [name]
  )
}

# EBS: require encrypted = true
deny[msg] {
  resource := input.resource.aws_ebs_volume[name]
  not resource.encrypted
  msg := sprintf(
    "EBS volume '%s': encrypted must be true",
    [name]
  )
}

# Secrets Manager: require KMS key (not AWS managed default)
deny[msg] {
  resource := input.resource.aws_secretsmanager_secret[name]
  not resource.kms_key_id
  msg := sprintf(
    "Secrets Manager secret '%s': kms_key_id must be set — use customer-managed KMS key",
    [name]
  )
}
