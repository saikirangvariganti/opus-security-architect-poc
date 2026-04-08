#!/usr/bin/env python3
"""
AWS Security Hub posture aggregation report for security architecture review.

Aggregates Security Hub findings by severity and control, producing a
security posture score and remediation priority list for architecture governance.

Usage:
    python scripts/security_posture_report.py --demo
    python scripts/security_posture_report.py --region eu-west-2 --output posture.json
"""

import argparse
import json
import os
import sys
from datetime import datetime

try:
    import boto3
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False


DEMO_FINDINGS = [
    {"control_id": "CIS.1.4", "title": "No root access key", "severity": "HIGH",
     "status": "PASSED", "count": 1},
    {"control_id": "CIS.1.10", "title": "MFA enabled for all IAM users", "severity": "MEDIUM",
     "status": "PASSED", "count": 1},
    {"control_id": "CIS.2.1", "title": "CloudTrail enabled all regions", "severity": "HIGH",
     "status": "PASSED", "count": 1},
    {"control_id": "CIS.2.6", "title": "CloudTrail log file validation", "severity": "LOW",
     "status": "PASSED", "count": 1},
    {"control_id": "CIS.3.1", "title": "Log metric filter for auth failures", "severity": "LOW",
     "status": "FAILED", "count": 1},
    {"control_id": "S3.1", "title": "S3 Block Public Access", "severity": "MEDIUM",
     "status": "PASSED", "count": 5},
    {"control_id": "S3.4", "title": "S3 server-side encryption", "severity": "MEDIUM",
     "status": "PASSED", "count": 5},
    {"control_id": "RDS.3", "title": "RDS DB instances no public access", "severity": "HIGH",
     "status": "PASSED", "count": 2},
    {"control_id": "RDS.3", "title": "RDS encryption at rest", "severity": "MEDIUM",
     "status": "FAILED", "count": 1},
    {"control_id": "IAM.1", "title": "IAM policies no full admin", "severity": "HIGH",
     "status": "PASSED", "count": 3},
    {"control_id": "EC2.19", "title": "Security groups no unrestricted SSH", "severity": "HIGH",
     "status": "FAILED", "count": 2},
    {"control_id": "KMS.4", "title": "KMS key rotation enabled", "severity": "MEDIUM",
     "status": "PASSED", "count": 4},
]

SEVERITY_WEIGHTS = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}


def get_security_hub_findings(session) -> list:
    """Aggregate Security Hub findings by control."""
    client = session.client("securityhub")
    findings_map = {}

    paginator = client.get_paginator("get_findings")
    for page in paginator.paginate(
        Filters={
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        },
        MaxResults=100,
    ):
        for f in page["Findings"]:
            control_id = f.get("ProductFields", {}).get("ControlId", "UNKNOWN")
            severity = f.get("Severity", {}).get("Label", "INFORMATIONAL")
            status = f.get("Compliance", {}).get("Status", "UNKNOWN")
            title = f.get("Title", "")
            key = control_id

            if key not in findings_map:
                findings_map[key] = {
                    "control_id": control_id,
                    "title": title,
                    "severity": severity,
                    "status": status,
                    "count": 0,
                }
            findings_map[key]["count"] += 1

    return list(findings_map.values())


def calculate_posture_score(findings: list) -> float:
    """
    Calculate security posture score (0-100).
    Weighted by severity — passed controls increase score, failed reduce it.
    """
    total_weight = 0
    passed_weight = 0

    for f in findings:
        weight = SEVERITY_WEIGHTS.get(f["severity"], 1)
        total_weight += weight * f["count"]
        if f["status"] in ("PASSED", "COMPLIANT"):
            passed_weight += weight * f["count"]

    if total_weight == 0:
        return 0.0
    return round(passed_weight / total_weight * 100, 1)


def generate_report(findings: list, output_path: str = None) -> dict:
    """Generate security posture report."""
    timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    score = calculate_posture_score(findings)

    passed = [f for f in findings if f["status"] in ("PASSED", "COMPLIANT")]
    failed = [f for f in findings if f["status"] not in ("PASSED", "COMPLIANT")]

    # Sort failed by severity weight descending (remediation priority order)
    failed_sorted = sorted(
        failed,
        key=lambda x: SEVERITY_WEIGHTS.get(x["severity"], 0),
        reverse=True,
    )

    report = {
        "generated_at": timestamp,
        "posture_score": score,
        "posture_rating": (
            "GOOD" if score >= 80 else
            "MODERATE" if score >= 60 else
            "POOR"
        ),
        "summary": {
            "total_controls": len(findings),
            "passed": len(passed),
            "failed": len(failed),
            "critical_failed": sum(1 for f in failed if f["severity"] == "CRITICAL"),
            "high_failed": sum(1 for f in failed if f["severity"] == "HIGH"),
        },
        "remediation_priorities": failed_sorted,
        "passed_controls": passed,
    }

    print(f"Security Posture Score: {score}/100 ({report['posture_rating']})")
    print(f"Controls: {len(passed)} passed, {len(failed)} failed")
    if failed_sorted:
        print(f"\nTop remediation priorities:")
        for f in failed_sorted[:5]:
            print(f"  [{f['severity']:8s}] {f['control_id']:15s} {f['title']}")

    if output_path:
        with open(output_path, "w") as fp:
            json.dump(report, fp, indent=2)
        print(f"\nFull report: {output_path}")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="AWS Security Hub posture report")
    parser.add_argument("--demo", action="store_true", help="Use demo data")
    parser.add_argument("--region", default="eu-west-2")
    parser.add_argument("--output", help="Output JSON file path")
    args = parser.parse_args()

    if args.demo or not BOTO3_AVAILABLE:
        findings = DEMO_FINDINGS
    else:
        session = boto3.Session(region_name=args.region)
        findings = get_security_hub_findings(session)

    report = generate_report(findings, args.output)

    # Fail if CRITICAL controls are failing
    if report["summary"]["critical_failed"] > 0:
        print(f"\nFAIL: {report['summary']['critical_failed']} CRITICAL controls are non-compliant",
              file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
