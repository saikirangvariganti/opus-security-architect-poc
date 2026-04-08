# opus-security-architect-poc

**Enterprise Cloud Security Architecture POC** — Opus Recruitment Solutions / Security Architect

Demonstrates security architecture capabilities: AWS security reference architecture via Terraform (IAM, KMS, Security Hub, GuardDuty, WAF), STRIDE threat model for a cloud-native application with DFD and control mapping, OPA/Conftest policy-as-code for encryption and IAM least-privilege enforcement, and zero-trust access patterns with identity-based network segmentation.

---

## Architecture Overview

```
Security Architecture Reference Model
    ├── Identity & Access (Zero Trust Layer)
    │   ├── IAM least-privilege (SCPs, permission boundaries)
    │   ├── Federated identity (OIDC/SAML)
    │   └── Just-in-time privileged access
    ├── Cloud Security Posture (AWS)
    │   ├── Security Hub (CIS benchmark, AWS Foundational)
    │   ├── GuardDuty (threat detection)
    │   ├── Config (compliance rules)
    │   └── WAF/Shield (edge protection)
    ├── Data Protection
    │   ├── KMS encryption (S3, RDS, EBS, Secrets Manager)
    │   └── TLS enforcement (ACM, HTTPS-only policies)
    └── Policy-as-Code Gates (OPA/Conftest)
        ├── Deny wildcard IAM actions
        ├── Require encryption for all data stores
        └── Deny public access to S3/RDS
    ↓
STRIDE Threat Model
    ├── DFD (Data Flow Diagrams) for critical system
    ├── Threat enumeration by STRIDE category
    └── Control mapping (mitigations → AWS services)
```

---

## Repository Structure

```
opus-security-architect-poc/
├── .github/workflows/
│   └── security-architecture-pipeline.yml  # CI: Conftest + tfsec + Checkov
├── terraform/security-baseline/
│   ├── main.tf                             # IAM, KMS, Security Hub, GuardDuty, WAF
│   └── variables.tf
├── threat-model/
│   └── stride_threat_model.md              # STRIDE analysis with DFD and control mapping
├── opa/policies/
│   ├── iam_least_privilege.rego            # Deny wildcard IAM
│   ├── encryption_required.rego           # Require KMS for data stores
│   └── no_public_access.rego              # Deny public S3/RDS
├── scripts/
│   └── security_posture_report.py         # Security Hub findings aggregation
└── requirements.txt
```

---

## Key Capabilities

| Capability | Implementation |
|---|---|
| **Cloud Security Architecture** | Terraform: AWS IAM/KMS/Security Hub/GuardDuty/WAF reference architecture |
| **Threat Modelling** | STRIDE analysis with DFD, threat enumeration, and control mapping |
| **Policy-as-Code** | OPA/Rego policies: IAM least-privilege, encryption, no public access |
| **CI/CD Security Gates** | GitHub Actions: Conftest + tfsec + Checkov pipeline |
| **Security Posture Reporting** | Python: Security Hub findings aggregation with CSV/JSON output |
