# AWS Automation Toolkit

> Python + Shell scripts for AWS infrastructure automation — mirrors the daily automation work I did at Marquardt India managing 15+ EC2 instances, EBS snapshots, and sync pipelines.

## Scripts

| Script | Language | Purpose |
|--------|----------|---------|
| `aws_resource_auditor.py` | Python (boto3) | Audit AWS resources — list EC2, RDS, S3 with cost/security flags |
| `ebs_snapshot_manager.sh` | Bash | Automate EBS snapshots with retention policy (create, rotate, delete old) |
| `log_analyzer.sh` | Bash | Parse application/system logs for anomalies and generate daily reports |

## Quick Start

### Prerequisites
- Python 3.8+ with `pip`
- AWS CLI configured (`aws configure`) or IAM role attached
- `jq` installed (`brew install jq` / `apt install jq`)

### Setup
```bash
cd aws-automation-toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Run

```bash
# Audit all AWS resources in your account
python aws_resource_auditor.py --region ap-south-1

# Audit specific service
python aws_resource_auditor.py --region ap-south-1 --service ec2

# EBS snapshot management (dry run first)
./ebs_snapshot_manager.sh --region ap-south-1 --dry-run
./ebs_snapshot_manager.sh --region ap-south-1 --retain-days 30

# Log analysis
./log_analyzer.sh /var/log/syslog
./log_analyzer.sh /var/log/app/sync.log --pattern "ERROR|WARN|CRITICAL"
```

## Interview Talking Points

- **"At Marquardt, I automated EBS snapshots across 15+ instances for disaster recovery."**
  → `ebs_snapshot_manager.sh` is a production-ready version of that automation.

- **"I analyzed ~10 daily sync reports/logs to identify anomalies."**
  → `log_analyzer.sh` automates the log parsing workflow I did manually.

- **"I managed AWS infrastructure including EC2, S3, Lambda, Route 53."**
  → `aws_resource_auditor.py` demonstrates the kind of resource inventory and compliance auditing I'd do regularly.

## Architecture Decisions

1. **boto3 over AWS CLI in Python** — boto3 gives structured JSON responses, proper error handling, and pagination. CLI is fine for one-liners but boto3 is better for complex logic.

2. **Shell for log parsing** — `grep`, `awk`, `sort`, `uniq` are the fastest tools for log analysis. No need to pull in Python for text processing that Unix pipes handle natively.

3. **Dry-run modes** — Every destructive operation supports `--dry-run` to preview changes before executing. Critical for production safety.

4. **IAM least privilege** — The auditor only needs `Describe*` and `List*` permissions. No write access required.

## Required IAM Permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:CreateSnapshot",
        "ec2:DeleteSnapshot",
        "ec2:CreateTags",
        "rds:DescribeDBInstances",
        "s3:ListAllMyBuckets",
        "s3:GetBucketVersioning",
        "s3:GetBucketEncryption",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketTagging"
      ],
      "Resource": "*"
    }
  ]
}
```
