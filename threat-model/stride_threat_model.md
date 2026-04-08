# STRIDE Threat Model — Cloud-Native Application

**System:** Cloud-native API platform on AWS (EKS + RDS + S3)
**Classification:** CONFIDENTIAL — Internal security architecture artefact
**Author:** Security Architect
**Framework:** STRIDE + SABSA (business-risk aligned controls)
**Review Date:** 2026-04-08

---

## 1. System Overview (Data Flow Diagram)

```
[User Browser]
     │  HTTPS (TLS 1.3)
     ▼
[CloudFront + WAF]  ── Rate limiting, OWASP Top 10 rules
     │
     ▼
[ALB + ACM TLS]     ── Certificate management, HTTPS enforcement
     │
     ▼
[EKS (API Service)] ── NetworkPolicy, RBAC, OPA/Gatekeeper
     │            │
     │            └── [Secrets Manager] ── KMS-encrypted secrets
     │
     ├──► [RDS (PostgreSQL)] ── Encrypted at rest (KMS), VPC private subnet
     │
     └──► [S3 (Documents)]   ── SSE-KMS, no public ACLs, VPC endpoint

[IAM Roles]  ──► least-privilege policies for each service
[CloudTrail] ──► all API calls logged to encrypted S3
[GuardDuty]  ──► threat intelligence, anomaly detection
[Security Hub] ── posture scoring against CIS and AWS Foundational
```

---

## 2. STRIDE Threat Analysis

### 2.1 Spoofing (Identity Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| S1 | Stolen API credentials used to impersonate service | HIGH | IAM role-based authentication (no long-lived keys) | Instance profiles + IRSA for EKS pods |
| S2 | JWT token forgery to bypass API auth | HIGH | Token signature validation + short expiry (15 min) | API Gateway authoriser + Cognito |
| S3 | Rogue container with service IAM role permissions | MEDIUM | IRSA + OPA admission control (block unannotated pods) | OPA/Gatekeeper ServiceAccountName policy |

**Residual Risk:** LOW — IRSA eliminates static credentials; short-lived tokens limit replay window.

### 2.2 Tampering (Integrity Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| T1 | Malicious S3 object injection via compromised service | HIGH | S3 Object Lock + MFA Delete + versioning | S3 bucket policy + KMS SSE |
| T2 | Container image tampered in registry | HIGH | Image signing + admission control | ECR image scanning + Cosign + OPA |
| T3 | Database record manipulation via SQL injection | CRITICAL | Parameterised queries + WAF SQLi rules | WAF managed rules + RDS parameter groups |
| T4 | IaC state tampered in S3 backend | MEDIUM | S3 versioning + DynamoDB state lock + KMS | Terraform backend encryption |

**Residual Risk:** MEDIUM for T3 — application-layer SQL injection requires developer training programme.

### 2.3 Repudiation (Non-Repudiation Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| R1 | Privileged user denies performing destructive action | HIGH | CloudTrail immutable audit log | CloudTrail + S3 Object Lock (WORM) |
| R2 | Service denies making API calls (incident attribution) | MEDIUM | CloudTrail + GuardDuty timeline correlation | CloudTrail + Security Lake |

**Residual Risk:** LOW — CloudTrail WORM storage prevents log tampering.

### 2.4 Information Disclosure (Confidentiality Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| I1 | S3 bucket misconfiguration exposes PII | CRITICAL | Block Public Access + Macie data classification | S3 Block Public Access + Macie |
| I2 | Secrets leaked in container environment variables | HIGH | Secrets Manager injection (no env vars) | Secrets Manager + CSI driver |
| I3 | Database credentials in code / git history | HIGH | Pre-commit secret scanning + Secrets Manager | git-secrets + Gitleaks CI gate |
| I4 | TLS downgrade attack exposing data in transit | MEDIUM | TLS 1.2 minimum policy on ALB + CloudFront | ALB security policy ELBSecurityPolicy-TLS13-1-2 |

**Residual Risk:** LOW — Secrets Manager + Block Public Access eliminate most common disclosure vectors.

### 2.5 Denial of Service (Availability Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| D1 | Layer 7 DDoS against API endpoint | HIGH | WAF rate limiting + AWS Shield Standard | WAF + CloudFront + Shield |
| D2 | Resource exhaustion via unauthenticated API calls | HIGH | API throttling + Cognito auth gate | API Gateway throttling (10K RPS) |
| D3 | Database connection pool exhaustion | MEDIUM | RDS Proxy connection pooling | RDS Proxy + EKS pod resource limits |

**Residual Risk:** MEDIUM for D1 — Shield Advanced recommended for critical production workloads.

### 2.6 Elevation of Privilege (Authorization Threats)

| Threat | Attack Vector | Severity | Control | AWS Implementation |
|---|---|---|---|---|
| E1 | Overprivileged IAM role allows lateral movement | CRITICAL | IAM permission boundaries + SCPs | AWS Organizations SCP + permission boundaries |
| E2 | Kubernetes privilege escalation via misconfigured RBAC | HIGH | RBAC least-privilege + OPA admission control | K8s RBAC + OPA/Gatekeeper |
| E3 | Container escape via privileged pod | HIGH | Disallow privileged containers (OPA policy) | OPA: disallow privileged + hostPID/hostNetwork |
| E4 | Assume role chain to reach higher privilege | MEDIUM | SCP deny assume-role cross-account | AWS Organizations SCP |

**Residual Risk:** LOW — SCPs + OPA create defence-in-depth for privilege escalation vectors.

---

## 3. Security Control Summary (SABSA Mapping)

| SABSA Layer | Security Domain | Control | Implementation |
|---|---|---|---|
| Business | Risk governance | Security architecture review board | Architecture approval gate |
| Architect | Security patterns | IAM zero-trust, encryption-by-default | AWS reference architecture |
| Designer | Technical standards | TLS 1.2+, KMS mandatory, no public access | Terraform + OPA policies |
| Builder | Implementation | IaC security controls + CI/CD gates | Conftest + tfsec + Checkov |
| Tradesman | Operations | Security Hub posture monitoring | Automated findings triage |
| Facilities | Infrastructure | Network segmentation, VPC private subnets | VPC + Security Groups |

---

## 4. Residual Risk Register

| Risk ID | Description | Severity | Owner | Target Remediation |
|---|---|---|---|---|
| RR-01 | SQL injection in legacy API endpoints | MEDIUM | App Engineering | Q2 2026 |
| RR-02 | Shield Advanced not enabled | MEDIUM | Platform | Q3 2026 |
| RR-03 | Developer secret scanning not universal | LOW | DevOps | Q2 2026 |
