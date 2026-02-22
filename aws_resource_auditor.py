#!/usr/bin/env python3
"""
AWS Resource Auditor
====================
Scans AWS account for EC2, RDS, and S3 resources.
Flags security issues and cost optimization opportunities.

Usage:
    python aws_resource_auditor.py --region ap-south-1
    python aws_resource_auditor.py --region ap-south-1 --service ec2
    python aws_resource_auditor.py --region ap-south-1 --output json

Mirrors the infrastructure audit process at Marquardt where I managed
15+ EC2 instances, S3 lifecycle policies, and RDS backups.
"""

import argparse
import json
import sys
from datetime import datetime, timezone

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
except ImportError:
    print("ERROR: boto3 is required. Install with: pip install boto3")
    sys.exit(1)

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None


# ──────────────────────────────────────────────
# EC2 Audit
# ──────────────────────────────────────────────
def audit_ec2(session, region):
    """Audit EC2 instances — running state, public IPs, EBS encryption."""
    ec2 = session.client("ec2", region_name=region)
    findings = []

    try:
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_id = instance["InstanceId"]
                    state = instance["State"]["Name"]
                    instance_type = instance["InstanceType"]
                    public_ip = instance.get("PublicIpAddress", "None")
                    launch_time = instance["LaunchTime"].strftime("%Y-%m-%d")

                    # Get instance name from tags
                    name = "unnamed"
                    for tag in instance.get("Tags", []):
                        if tag["Key"] == "Name":
                            name = tag["Value"]
                            break

                    # Security flags
                    flags = []
                    if public_ip != "None":
                        flags.append("⚠️  PUBLIC_IP")
                    if not instance.get("IamInstanceProfile"):
                        flags.append("⚠️  NO_IAM_ROLE")

                    # Check EBS encryption
                    for vol in instance.get("BlockDeviceMappings", []):
                        vol_id = vol.get("Ebs", {}).get("VolumeId")
                        if vol_id:
                            vol_info = ec2.describe_volumes(VolumeIds=[vol_id])
                            if not vol_info["Volumes"][0].get("Encrypted"):
                                flags.append("🔴 UNENCRYPTED_EBS")

                    # Cost flag — stopped instances still cost for EBS
                    if state == "stopped":
                        flags.append("💰 STOPPED_COST")

                    findings.append({
                        "resource": "EC2",
                        "id": instance_id,
                        "name": name,
                        "state": state,
                        "type": instance_type,
                        "public_ip": public_ip,
                        "launched": launch_time,
                        "flags": ", ".join(flags) if flags else "✅ OK",
                    })

    except ClientError as e:
        findings.append({
            "resource": "EC2",
            "id": "ERROR",
            "name": str(e),
            "state": "-",
            "type": "-",
            "public_ip": "-",
            "launched": "-",
            "flags": "❌ ACCESS_DENIED",
        })

    return findings


# ──────────────────────────────────────────────
# RDS Audit
# ──────────────────────────────────────────────
def audit_rds(session, region):
    """Audit RDS instances — encryption, public access, backup retention."""
    rds = session.client("rds", region_name=region)
    findings = []

    try:
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page["DBInstances"]:
                db_id = db["DBInstanceIdentifier"]
                engine = f"{db['Engine']} {db.get('EngineVersion', '')}"
                status = db["DBInstanceStatus"]
                instance_class = db["DBInstanceClass"]
                multi_az = db.get("MultiAZ", False)
                public = db.get("PubliclyAccessible", False)
                encrypted = db.get("StorageEncrypted", False)
                backup_days = db.get("BackupRetentionPeriod", 0)

                flags = []
                if public:
                    flags.append("🔴 PUBLICLY_ACCESSIBLE")
                if not encrypted:
                    flags.append("🔴 UNENCRYPTED")
                if backup_days < 7:
                    flags.append(f"⚠️  LOW_BACKUP({backup_days}d)")
                if not multi_az:
                    flags.append("⚠️  SINGLE_AZ")

                findings.append({
                    "resource": "RDS",
                    "id": db_id,
                    "engine": engine,
                    "status": status,
                    "class": instance_class,
                    "multi_az": "Yes" if multi_az else "No",
                    "backup_days": backup_days,
                    "flags": ", ".join(flags) if flags else "✅ OK",
                })

    except ClientError as e:
        findings.append({
            "resource": "RDS",
            "id": "ERROR",
            "engine": str(e),
            "status": "-",
            "class": "-",
            "multi_az": "-",
            "backup_days": "-",
            "flags": "❌ ACCESS_DENIED",
        })

    return findings


# ──────────────────────────────────────────────
# S3 Audit
# ──────────────────────────────────────────────
def audit_s3(session, region):
    """Audit S3 buckets — versioning, encryption, public access blocks."""
    s3 = session.client("s3", region_name=region)
    findings = []

    try:
        buckets = s3.list_buckets().get("Buckets", [])

        for bucket in buckets:
            bucket_name = bucket["Name"]
            created = bucket["CreationDate"].strftime("%Y-%m-%d")
            flags = []

            # Check versioning
            try:
                versioning = s3.get_bucket_versioning(Bucket=bucket_name)
                v_status = versioning.get("Status", "Disabled")
                if v_status != "Enabled":
                    flags.append("⚠️  NO_VERSIONING")
            except ClientError:
                v_status = "Unknown"

            # Check encryption
            try:
                s3.get_bucket_encryption(Bucket=bucket_name)
                encrypted = "Yes"
            except ClientError as e:
                if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                    encrypted = "No"
                    flags.append("🔴 UNENCRYPTED")
                else:
                    encrypted = "Unknown"

            # Check public access block
            try:
                pub = s3.get_public_access_block(Bucket=bucket_name)
                config = pub["PublicAccessBlockConfiguration"]
                if not all([
                    config.get("BlockPublicAcls"),
                    config.get("BlockPublicPolicy"),
                    config.get("IgnorePublicAcls"),
                    config.get("RestrictPublicBuckets"),
                ]):
                    flags.append("🔴 PUBLIC_ACCESS_POSSIBLE")
            except ClientError:
                flags.append("⚠️  NO_PUBLIC_ACCESS_BLOCK")

            findings.append({
                "resource": "S3",
                "bucket": bucket_name,
                "created": created,
                "versioning": v_status,
                "encrypted": encrypted,
                "flags": ", ".join(flags) if flags else "✅ OK",
            })

    except ClientError as e:
        findings.append({
            "resource": "S3",
            "bucket": "ERROR",
            "created": str(e),
            "versioning": "-",
            "encrypted": "-",
            "flags": "❌ ACCESS_DENIED",
        })

    return findings


# ──────────────────────────────────────────────
# Report Generation
# ──────────────────────────────────────────────
def print_report(title, findings, output_format="table"):
    """Print audit findings in table or JSON format."""
    if not findings:
        print(f"\n{'=' * 60}")
        print(f"  {title}: No resources found")
        print(f"{'=' * 60}")
        return

    if output_format == "json":
        print(json.dumps(findings, indent=2, default=str))
        return

    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")

    if tabulate:
        print(tabulate(findings, headers="keys", tablefmt="grid"))
    else:
        # Fallback if tabulate not installed
        for finding in findings:
            for key, value in finding.items():
                print(f"  {key}: {value}")
            print("-" * 40)

    # Summary
    total = len(findings)
    issues = sum(1 for f in findings if "🔴" in str(f.get("flags", "")))
    warnings = sum(1 for f in findings if "⚠️" in str(f.get("flags", "")))
    print(f"\n  Total: {total} | 🔴 Critical: {issues} | ⚠️  Warnings: {warnings}")


def generate_summary(all_findings):
    """Generate overall audit summary."""
    total = len(all_findings)
    critical = sum(1 for f in all_findings if "🔴" in str(f.get("flags", "")))
    warnings = sum(1 for f in all_findings if "⚠️" in str(f.get("flags", "")))
    clean = sum(1 for f in all_findings if f.get("flags") == "✅ OK")

    print(f"\n{'=' * 60}")
    print(f"  AUDIT SUMMARY — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"{'=' * 60}")
    print(f"  Total Resources Scanned: {total}")
    print(f"  ✅ Clean:                {clean}")
    print(f"  ⚠️  Warnings:            {warnings}")
    print(f"  🔴 Critical Issues:      {critical}")
    print(f"{'=' * 60}")

    if critical > 0:
        print("\n  🔴 CRITICAL — Immediate action required!")
        for f in all_findings:
            if "🔴" in str(f.get("flags", "")):
                res_id = f.get("id") or f.get("bucket", "unknown")
                print(f"    → {f['resource']} {res_id}: {f['flags']}")


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="AWS Resource Auditor — scan for security & cost issues"
    )
    parser.add_argument(
        "--region",
        default="ap-south-1",
        help="AWS region to audit (default: ap-south-1)",
    )
    parser.add_argument(
        "--service",
        choices=["ec2", "rds", "s3", "all"],
        default="all",
        help="Service to audit (default: all)",
    )
    parser.add_argument(
        "--output",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="AWS CLI profile name (optional)",
    )
    args = parser.parse_args()

    # Create boto3 session
    try:
        session_kwargs = {}
        if args.profile:
            session_kwargs["profile_name"] = args.profile
        session = boto3.Session(**session_kwargs)

        # Verify credentials
        sts = session.client("sts", region_name=args.region)
        identity = sts.get_caller_identity()
        print(f"✅ Authenticated as: {identity['Arn']}")
        print(f"   Account: {identity['Account']}")
        print(f"   Region:  {args.region}")

    except NoCredentialsError:
        print("❌ No AWS credentials found!")
        print("   Run 'aws configure' or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY")
        sys.exit(1)
    except ClientError as e:
        print(f"❌ Authentication failed: {e}")
        sys.exit(1)

    all_findings = []

    # Run audits
    if args.service in ("ec2", "all"):
        ec2_findings = audit_ec2(session, args.region)
        print_report("EC2 INSTANCES", ec2_findings, args.output)
        all_findings.extend(ec2_findings)

    if args.service in ("rds", "all"):
        rds_findings = audit_rds(session, args.region)
        print_report("RDS DATABASES", rds_findings, args.output)
        all_findings.extend(rds_findings)

    if args.service in ("s3", "all"):
        s3_findings = audit_s3(session, args.region)
        print_report("S3 BUCKETS", s3_findings, args.output)
        all_findings.extend(s3_findings)

    # Overall summary
    if args.output == "table" and args.service == "all":
        generate_summary(all_findings)


if __name__ == "__main__":
    main()
