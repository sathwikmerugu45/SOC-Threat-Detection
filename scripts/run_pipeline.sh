#!/usr/bin/env bash
#
# Convenience script: ingest a CSV and run detection in one step.
#
# Usage:
#   ./scripts/run_pipeline.sh path/to/file.csv [API_BASE]
#
# API_BASE defaults to http://localhost:8000

set -euo pipefail

CSV_PATH="${1:?Usage: $0 path/to/file.csv [API_BASE]}"
API_BASE="${2:-http://localhost:8000}"

if [ ! -f "$CSV_PATH" ]; then
  echo "File not found: $CSV_PATH" >&2
  exit 1
fi

echo "Ingesting $CSV_PATH ..."
curl -sS -X POST "$API_BASE/api/ingest" -F "file=@${CSV_PATH}" | python3 -m json.tool

echo
echo "Running detection ..."
curl -sS -X POST "$API_BASE/api/detect" | python3 -m json.tool

echo
echo "Done. View results at $API_BASE/"
