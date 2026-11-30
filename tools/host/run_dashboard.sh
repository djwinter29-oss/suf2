#!/usr/bin/env bash
# Serve a Git-versioned dashboard locally (packing happens in the browser).
# Usage: tools/host/run_dashboard.sh [port]     (default 8000)
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
port=${1:-8000}
exec "${PYTHON:-python3}" "$root/host/direct/dashboard_site.py" serve --port "$port"
