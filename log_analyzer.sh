#!/usr/bin/env bash
#
# Log Analyzer
# ============
# Parses application/system logs to identify anomalies, error patterns,
# and generate daily summary reports.
#
# Mirrors the daily sync log analysis at Marquardt where I reviewed
# ~10 daily sync reports to identify anomalies and drive corrective actions.
#
# Usage:
#   ./log_analyzer.sh /var/log/syslog
#   ./log_analyzer.sh app.log --pattern "ERROR|WARN"
#   ./log_analyzer.sh app.log --top 20 --output report.txt
#
# Works with any text-based log format (syslog, JSON, app logs)

set -euo pipefail

# ──────────────────────────────────────────────
# Defaults
# ──────────────────────────────────────────────
PATTERN="ERROR|WARN|CRITICAL|FATAL|Exception|Traceback|FAIL"
TOP_N=10
OUTPUT_FILE=""
LOG_FILE=""

# ──────────────────────────────────────────────
# Colors
# ──────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ──────────────────────────────────────────────
# Usage
# ──────────────────────────────────────────────
usage() {
    cat <<EOF
Log Analyzer — Parse logs for anomalies and generate reports

USAGE:
    $(basename "$0") <log_file> [OPTIONS]

ARGUMENTS:
    log_file                Path to the log file to analyze

OPTIONS:
    --pattern <regex>       Custom error pattern (default: ERROR|WARN|CRITICAL|FATAL)
    --top <N>               Show top N error types (default: 10)
    --output <file>         Save report to file
    --last-hours <N>        Only analyze logs from last N hours
    -h, --help              Show this help

EXAMPLES:
    $(basename "$0") /var/log/syslog
    $(basename "$0") app.log --pattern "timeout|connection refused"
    $(basename "$0") sync.log --top 20 --output daily-report.txt

EOF
    exit 0
}

# ──────────────────────────────────────────────
# Parse Arguments
# ──────────────────────────────────────────────
if [[ $# -lt 1 ]]; then
    usage
fi

LOG_FILE="$1"
shift

while [[ $# -gt 0 ]]; do
    case $1 in
        --pattern)    PATTERN="$2";     shift 2 ;;
        --top)        TOP_N="$2";       shift 2 ;;
        --output)     OUTPUT_FILE="$2"; shift 2 ;;
        -h|--help)    usage                     ;;
        *)            echo "Unknown option: $1"; usage ;;
    esac
done

# ──────────────────────────────────────────────
# Validation
# ──────────────────────────────────────────────
if [[ ! -f "$LOG_FILE" ]]; then
    echo -e "${RED}ERROR: File not found: $LOG_FILE${NC}"
    exit 1
fi

# ──────────────────────────────────────────────
# Analysis Functions
# ──────────────────────────────────────────────
section() {
    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "  $1"
    echo "════════════════════════════════════════════════════════════"
}

# Overview stats
analyze_overview() {
    section "LOG OVERVIEW"

    local total_lines error_lines warn_lines critical_lines
    total_lines=$(wc -l < "$LOG_FILE" | tr -d ' ')
    error_lines=$(grep -ciE "ERROR" "$LOG_FILE" 2>/dev/null || echo 0)
    warn_lines=$(grep -ciE "WARN" "$LOG_FILE" 2>/dev/null || echo 0)
    critical_lines=$(grep -ciE "CRITICAL|FATAL" "$LOG_FILE" 2>/dev/null || echo 0)

    local file_size
    if [[ "$(uname)" == "Darwin" ]]; then
        file_size=$(stat -f "%z" "$LOG_FILE" | awk '{printf "%.1f KB", $1/1024}')
    else
        file_size=$(stat --printf="%s" "$LOG_FILE" | awk '{printf "%.1f KB", $1/1024}')
    fi

    echo "  File:       $LOG_FILE"
    echo "  Size:       $file_size"
    echo "  Total Lines: $total_lines"
    echo ""
    echo "  Severity Breakdown:"
    echo "    🔴 CRITICAL/FATAL: $critical_lines"
    echo "    🔴 ERROR:          $error_lines"
    echo "    ⚠️  WARN:           $warn_lines"
    echo "    ✅ Other:          $((total_lines - error_lines - warn_lines - critical_lines))"

    # Error rate
    if [[ "$total_lines" -gt 0 ]]; then
        local error_rate
        error_rate=$(awk "BEGIN {printf \"%.1f\", ($error_lines + $critical_lines) / $total_lines * 100}")
        echo ""
        echo "  Error Rate: ${error_rate}%"

        if (( $(echo "$error_rate > 5" | bc -l 2>/dev/null || echo 0) )); then
            echo -e "  ${RED}⚠️  Error rate above 5% — investigate immediately!${NC}"
        fi
    fi
}

# Top error patterns
analyze_top_errors() {
    section "TOP $TOP_N ERROR PATTERNS"

    local matches
    matches=$(grep -iE "$PATTERN" "$LOG_FILE" 2>/dev/null || true)

    if [[ -z "$matches" ]]; then
        echo "  No matches found for pattern: $PATTERN"
        return
    fi

    # Extract error messages (remove timestamps and common prefixes)
    echo "$matches" \
        | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]+[Z]?\s*//' \
        | sed -E 's/^[A-Za-z]{3}\s+[0-9]+\s+[0-9:]+\s+\S+\s+//' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -n "$TOP_N" \
        | awk '{printf "  %5d  %s\n", $1, substr($0, index($0,$2))}'
}

# Time-based distribution
analyze_time_distribution() {
    section "ERROR DISTRIBUTION BY HOUR"

    local has_timestamps
    has_timestamps=$(grep -cE "^[0-9]{4}-[0-9]{2}-[0-9]{2}" "$LOG_FILE" 2>/dev/null || echo 0)

    if [[ "$has_timestamps" -eq 0 ]]; then
        # Try syslog format
        has_timestamps=$(grep -cE "^[A-Za-z]{3}\s+[0-9]+" "$LOG_FILE" 2>/dev/null || echo 0)
    fi

    if [[ "$has_timestamps" -eq 0 ]]; then
        echo "  (Cannot determine time distribution — no recognized timestamp format)"
        return
    fi

    echo "  Hour   Errors  Visual"
    echo "  ----   ------  ------"

    # Extract hours from ISO or syslog timestamps and count errors per hour
    grep -iE "$PATTERN" "$LOG_FILE" 2>/dev/null \
        | grep -oE '([0-9]{2}):[0-9]{2}:[0-9]{2}' \
        | cut -d: -f1 \
        | sort \
        | uniq -c \
        | sort -k2 \
        | while read -r count hour; do
            local bar
            bar=$(printf '%*s' "$((count > 50 ? 50 : count))" '' | tr ' ' '█')
            printf "  %s:00  %5d  %s\n" "$hour" "$count" "$bar"
        done

    if [[ $(grep -iE "$PATTERN" "$LOG_FILE" 2>/dev/null | wc -l) -eq 0 ]]; then
        echo "  (No errors found)"
    fi
}

# Recent errors (last 20)
show_recent_errors() {
    section "MOST RECENT ERRORS (Last 20)"

    grep -iE "$PATTERN" "$LOG_FILE" 2>/dev/null | tail -20 | while read -r line; do
        if echo "$line" | grep -qiE "CRITICAL|FATAL"; then
            echo -e "  ${RED}$line${NC}"
        elif echo "$line" | grep -qiE "ERROR"; then
            echo -e "  ${YELLOW}$line${NC}"
        else
            echo "  $line"
        fi
    done

    if ! grep -qiE "$PATTERN" "$LOG_FILE" 2>/dev/null; then
        echo "  ✅ No errors found!"
    fi
}

# Recommendations
generate_recommendations() {
    section "RECOMMENDATIONS"

    local error_count critical_count
    error_count=$(grep -ciE "ERROR" "$LOG_FILE" 2>/dev/null || echo 0)
    critical_count=$(grep -ciE "CRITICAL|FATAL" "$LOG_FILE" 2>/dev/null || echo 0)

    local reco_count=0

    if [[ "$critical_count" -gt 0 ]]; then
        ((reco_count++))
        echo "  $reco_count. 🔴 $critical_count CRITICAL/FATAL errors found — requires immediate investigation"
    fi

    if grep -qiE "timeout|timed out" "$LOG_FILE" 2>/dev/null; then
        ((reco_count++))
        local timeout_count
        timeout_count=$(grep -ciE "timeout|timed out" "$LOG_FILE" 2>/dev/null || echo 0)
        echo "  $reco_count. ⚠️  $timeout_count timeout errors — check network connectivity and service health"
    fi

    if grep -qiE "out of memory|OOM|MemoryError" "$LOG_FILE" 2>/dev/null; then
        ((reco_count++))
        echo "  $reco_count. 🔴 Memory errors detected — consider scaling up or optimizing memory usage"
    fi

    if grep -qiE "connection refused|ECONNREFUSED" "$LOG_FILE" 2>/dev/null; then
        ((reco_count++))
        echo "  $reco_count. ⚠️  Connection refused errors — verify dependent services are running"
    fi

    if grep -qiE "disk full|no space left" "$LOG_FILE" 2>/dev/null; then
        ((reco_count++))
        echo "  $reco_count. 🔴 Disk space issues — clean up old logs, expand storage"
    fi

    if grep -qiE "permission denied|access denied|403" "$LOG_FILE" 2>/dev/null; then
        ((reco_count++))
        echo "  $reco_count. ⚠️  Permission/access errors — review IAM policies and file permissions"
    fi

    if [[ "$reco_count" -eq 0 ]]; then
        echo "  ✅ No critical patterns detected — system looks healthy!"
    fi
}

# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────
main() {
    local header
    header=$(cat <<EOF

╔══════════════════════════════════════════════════╗
║  Log Analyzer                                    ║
║  Anomaly detection & daily report generation     ║
╚══════════════════════════════════════════════════╝

  Report Generated: $(date '+%Y-%m-%d %H:%M:%S')
  Pattern: $PATTERN
EOF
    )

    if [[ -n "$OUTPUT_FILE" ]]; then
        # Write to file (strip ANSI colors)
        {
            echo "$header"
            analyze_overview
            analyze_top_errors
            analyze_time_distribution
            show_recent_errors
            generate_recommendations
        } | sed 's/\x1b\[[0-9;]*m//g' > "$OUTPUT_FILE"
        echo -e "${GREEN}✅ Report saved to: $OUTPUT_FILE${NC}"
    else
        echo "$header"
        analyze_overview
        analyze_top_errors
        analyze_time_distribution
        show_recent_errors
        generate_recommendations
    fi
}

main
