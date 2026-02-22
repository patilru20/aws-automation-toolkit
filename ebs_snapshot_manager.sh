#!/usr/bin/env bash
#
# EBS Snapshot Manager
# ====================
# Automates EBS snapshot creation with retention-based cleanup.
# Mirrors the EBS snapshot automation at Marquardt for 15+ EC2 instances.
#
# Usage:
#   ./ebs_snapshot_manager.sh --region ap-south-1 --dry-run
#   ./ebs_snapshot_manager.sh --region ap-south-1 --retain-days 30
#   ./ebs_snapshot_manager.sh --region ap-south-1 --volume-id vol-0abc123
#
# Requirements: aws-cli, jq

set -euo pipefail

# ──────────────────────────────────────────────
# Defaults
# ──────────────────────────────────────────────
REGION="ap-south-1"
RETAIN_DAYS=30
DRY_RUN=false
VOLUME_ID=""
TAG_KEY="ManagedBy"
TAG_VALUE="ebs-snapshot-manager"

# ──────────────────────────────────────────────
# Colors
# ──────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
log_info()  { echo -e "${GREEN}[INFO]${NC}  $(date '+%Y-%m-%d %H:%M:%S') $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $(date '+%Y-%m-%d %H:%M:%S') $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"; }
log_dry()   { echo -e "${BLUE}[DRY-RUN]${NC} $*"; }

# ──────────────────────────────────────────────
# Usage
# ──────────────────────────────────────────────
usage() {
    cat <<EOF
EBS Snapshot Manager — Automated backup with retention policy

USAGE:
    $(basename "$0") [OPTIONS]

OPTIONS:
    --region <region>       AWS region (default: ap-south-1)
    --retain-days <days>    Days to retain snapshots (default: 30)
    --volume-id <vol-id>    Specific volume to snapshot (default: all attached)
    --dry-run               Preview actions without executing
    -h, --help              Show this help

EXAMPLES:
    $(basename "$0") --dry-run                    # Preview all actions
    $(basename "$0") --retain-days 7              # Keep snapshots for 7 days
    $(basename "$0") --volume-id vol-0abc123      # Snapshot specific volume

EOF
    exit 0
}

# ──────────────────────────────────────────────
# Parse Arguments
# ──────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case $1 in
        --region)       REGION="$2";      shift 2 ;;
        --retain-days)  RETAIN_DAYS="$2"; shift 2 ;;
        --volume-id)    VOLUME_ID="$2";   shift 2 ;;
        --dry-run)      DRY_RUN=true;     shift   ;;
        -h|--help)      usage                     ;;
        *)              log_error "Unknown option: $1"; usage ;;
    esac
done

# ──────────────────────────────────────────────
# Dependency Check
# ──────────────────────────────────────────────
check_dependencies() {
    for cmd in aws jq; do
        if ! command -v "$cmd" &>/dev/null; then
            log_error "$cmd is required but not installed."
            exit 1
        fi
    done
    log_info "Dependencies OK (aws, jq)"
}

# ──────────────────────────────────────────────
# Verify AWS Credentials
# ──────────────────────────────────────────────
verify_credentials() {
    local identity
    identity=$(aws sts get-caller-identity --region "$REGION" 2>/dev/null) || {
        log_error "AWS credentials not configured. Run 'aws configure'."
        exit 1
    }

    local account arn
    account=$(echo "$identity" | jq -r '.Account')
    arn=$(echo "$identity" | jq -r '.Arn')
    log_info "Authenticated: $arn (Account: $account)"
}

# ──────────────────────────────────────────────
# Get Volumes to Snapshot
# ──────────────────────────────────────────────
get_volumes() {
    if [[ -n "$VOLUME_ID" ]]; then
        echo "$VOLUME_ID"
        return
    fi

    # Get all in-use EBS volumes in the region
    aws ec2 describe-volumes \
        --region "$REGION" \
        --filters "Name=status,Values=in-use" \
        --query "Volumes[].VolumeId" \
        --output text
}

# ──────────────────────────────────────────────
# Create Snapshots
# ──────────────────────────────────────────────
create_snapshots() {
    local volumes created=0 failed=0

    volumes=$(get_volumes)

    if [[ -z "$volumes" ]]; then
        log_warn "No in-use volumes found in $REGION"
        return
    fi

    log_info "Creating snapshots for volumes in $REGION..."

    for vol_id in $volumes; do
        local description="Automated backup $(date '+%Y-%m-%d') | $vol_id"

        if $DRY_RUN; then
            log_dry "Would create snapshot for $vol_id"
            ((created++))
            continue
        fi

        local snapshot_id
        snapshot_id=$(aws ec2 create-snapshot \
            --region "$REGION" \
            --volume-id "$vol_id" \
            --description "$description" \
            --tag-specifications "ResourceType=snapshot,Tags=[{Key=$TAG_KEY,Value=$TAG_VALUE},{Key=VolumeId,Value=$vol_id},{Key=CreatedDate,Value=$(date -u '+%Y-%m-%d')}]" \
            --query 'SnapshotId' \
            --output text 2>/dev/null) || {
                log_error "Failed to create snapshot for $vol_id"
                ((failed++))
                continue
            }

        log_info "✅ Created snapshot $snapshot_id for $vol_id"
        ((created++))
    done

    echo ""
    log_info "Snapshot creation complete: $created created, $failed failed"
}

# ──────────────────────────────────────────────
# Delete Expired Snapshots
# ──────────────────────────────────────────────
cleanup_snapshots() {
    log_info "Cleaning up snapshots older than $RETAIN_DAYS days..."

    # Calculate cutoff date
    local cutoff_date
    if [[ "$(uname)" == "Darwin" ]]; then
        cutoff_date=$(date -v-"${RETAIN_DAYS}d" '+%Y-%m-%d')
    else
        cutoff_date=$(date -d "-${RETAIN_DAYS} days" '+%Y-%m-%d')
    fi

    log_info "Cutoff date: $cutoff_date"

    # Find snapshots managed by this tool
    local snapshots
    snapshots=$(aws ec2 describe-snapshots \
        --region "$REGION" \
        --owner-ids self \
        --filters "Name=tag:$TAG_KEY,Values=$TAG_VALUE" \
        --query "Snapshots[?StartTime<='${cutoff_date}T00:00:00Z'].{Id:SnapshotId,Date:StartTime,Vol:VolumeId}" \
        --output json 2>/dev/null)

    local count
    count=$(echo "$snapshots" | jq length)

    if [[ "$count" -eq 0 ]]; then
        log_info "No expired snapshots to clean up"
        return
    fi

    log_info "Found $count expired snapshots"

    local deleted=0
    echo "$snapshots" | jq -c '.[]' | while read -r snap; do
        local snap_id vol_id snap_date
        snap_id=$(echo "$snap" | jq -r '.Id')
        vol_id=$(echo "$snap" | jq -r '.Vol // "unknown"')
        snap_date=$(echo "$snap" | jq -r '.Date')

        if $DRY_RUN; then
            log_dry "Would delete $snap_id (vol: $vol_id, created: $snap_date)"
        else
            aws ec2 delete-snapshot \
                --region "$REGION" \
                --snapshot-id "$snap_id" 2>/dev/null && {
                    log_info "🗑️  Deleted $snap_id (vol: $vol_id, created: $snap_date)"
                } || {
                    log_error "Failed to delete $snap_id"
                }
        fi
    done

    log_info "Cleanup complete"
}

# ──────────────────────────────────────────────
# Status Report
# ──────────────────────────────────────────────
status_report() {
    log_info "Generating snapshot status report..."

    local snapshots
    snapshots=$(aws ec2 describe-snapshots \
        --region "$REGION" \
        --owner-ids self \
        --filters "Name=tag:$TAG_KEY,Values=$TAG_VALUE" \
        --query "Snapshots[].{Id:SnapshotId,Vol:VolumeId,State:State,Size:VolumeSize,Date:StartTime}" \
        --output json 2>/dev/null)

    local count
    count=$(echo "$snapshots" | jq length)

    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "  EBS SNAPSHOT STATUS — $(date '+%Y-%m-%d %H:%M:%S')"
    echo "  Region: $REGION | Retention: ${RETAIN_DAYS} days"
    echo "════════════════════════════════════════════════════════════"

    if [[ "$count" -eq 0 ]]; then
        echo "  No managed snapshots found."
    else
        echo "$snapshots" | jq -r '.[] | "  \(.Id)  \(.Vol // "N/A")  \(.State)  \(.Size)GB  \(.Date)"'
        echo ""
        echo "  Total managed snapshots: $count"
    fi

    echo "════════════════════════════════════════════════════════════"
}

# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────
main() {
    echo ""
    echo "╔══════════════════════════════════════════════════╗"
    echo "║  EBS Snapshot Manager                           ║"
    echo "║  Automated backup with retention policy         ║"
    echo "╚══════════════════════════════════════════════════╝"
    echo ""

    if $DRY_RUN; then
        log_warn "DRY RUN MODE — no changes will be made"
        echo ""
    fi

    check_dependencies
    verify_credentials

    echo ""
    create_snapshots
    echo ""
    cleanup_snapshots
    echo ""
    status_report
}

main
