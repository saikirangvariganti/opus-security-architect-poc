package main

# Security Architecture Policy: No Public Access
# All data stores and compute must be private — no public ACLs, policies, or endpoints

# S3: require Block Public Access settings
deny[msg] {
  resource := input.resource.aws_s3_bucket_public_access_block[name]
  not resource.block_public_acls
  msg := sprintf("S3 bucket '%s': block_public_acls must be true", [name])
}

deny[msg] {
  resource := input.resource.aws_s3_bucket_public_access_block[name]
  not resource.block_public_policy
  msg := sprintf("S3 bucket '%s': block_public_policy must be true", [name])
}

deny[msg] {
  resource := input.resource.aws_s3_bucket_public_access_block[name]
  not resource.restrict_public_buckets
  msg := sprintf("S3 bucket '%s': restrict_public_buckets must be true", [name])
}

# S3: reject buckets without public access block
deny[msg] {
  resource := input.resource.aws_s3_bucket[name]
  not input.resource.aws_s3_bucket_public_access_block[name]
  msg := sprintf(
    "S3 bucket '%s': aws_s3_bucket_public_access_block resource is required",
    [name]
  )
}

# RDS: require no_publicly_accessible
deny[msg] {
  resource := input.resource.aws_db_instance[name]
  resource.publicly_accessible == true
  msg := sprintf(
    "RDS instance '%s': publicly_accessible must be false — database must be in private subnet",
    [name]
  )
}

# EC2: reject public IP assignment
deny[msg] {
  resource := input.resource.aws_instance[name]
  resource.associate_public_ip_address == true
  msg := sprintf(
    "EC2 instance '%s': associate_public_ip_address must be false — use NAT gateway for outbound",
    [name]
  )
}

# EKS: reject public API endpoint without IP restrictions
deny[msg] {
  resource := input.resource.aws_eks_cluster[name]
  resource.vpc_config.endpoint_public_access == true
  count(resource.vpc_config.public_access_cidrs) == 0
  msg := sprintf(
    "EKS cluster '%s': public endpoint enabled without IP restrictions — set endpoint_public_access=false or restrict public_access_cidrs",
    [name]
  )
}
