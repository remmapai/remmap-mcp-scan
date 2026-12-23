#!/usr/bin/env bash
set -euo pipefail

TARGET_PATH="${RMS_PATH:-.}"
REPORT_FORMAT="${RMS_FORMAT:-sarif}"
OUTPUT_FILE="${RMS_SARIF_FILE:-remmap-mcp-scan.sarif}"
FAIL_ON="${RMS_FAIL_ON:-high}"
THREAT_FEED="${RMS_THREAT_FEED:-}"
ACTION_PATH="${RMS_ACTION_PATH:-$(cd "$(dirname "$0")/.." && pwd)}"

export PYTHONPATH="$ACTION_PATH/src${PYTHONPATH:+:$PYTHONPATH}"

CMD=(python3 -m remmap_mcp_scan scan "$TARGET_PATH" --format "$REPORT_FORMAT" --fail-on "$FAIL_ON" --output "$OUTPUT_FILE")
if [ -n "$THREAT_FEED" ]; then
  CMD+=(--threat-feed "$THREAT_FEED")
fi

set +e
"${CMD[@]}"
EXIT_CODE=$?
set -e

JSON_SUMMARY=$(python3 -m remmap_mcp_scan scan "$TARGET_PATH" --format json --fail-on none ${THREAT_FEED:+--threat-feed "$THREAT_FEED"})

COUNTS=$(python3 -c '
import json, sys
data = json.loads(sys.argv[1])
s = data.get("summary", {})
by_sev = s.get("by_severity", {})
print(s.get("total_findings", 0), by_sev.get("critical", 0), by_sev.get("high", 0))
' "$JSON_SUMMARY")

read -r TOTAL CRITICAL HIGH <<< "$COUNTS"
PASSED="true"
if [ "$EXIT_CODE" -ne 0 ]; then
  PASSED="false"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "sarif-file=$OUTPUT_FILE"
    echo "findings-count=$TOTAL"
    echo "critical-count=$CRITICAL"
    echo "high-count=$HIGH"
    echo "passed=$PASSED"
  } >> "$GITHUB_OUTPUT"
fi

echo "remmap-mcp-scan completed: total=$TOTAL critical=$CRITICAL high=$HIGH passed=$PASSED output=$OUTPUT_FILE"
exit "$EXIT_CODE"
