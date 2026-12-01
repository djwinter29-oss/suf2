#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Run Python, .NET/interoperability and dashboard checks.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../host" && pwd)
python=${PYTHON:-python3}
export PYTHONPATH="$here/python/src${PYTHONPATH:+:$PYTHONPATH}"
echo "==> Python"
"$python" -m unittest discover -s "$here/python/tests"
if command -v dotnet >/dev/null; then
    echo "==> .NET"
    dotnet test "$here/dotnet/suf2.slnx" -c Release --nologo -v quiet
    "$python" "$here/../tests/host/check_cli_interop.py"
else
    echo "==> .NET skipped (dotnet not found)"
fi
if command -v npm >/dev/null; then
    echo "==> dashboard"
    npm --prefix "$here/direct" run checks --silent
    npm --prefix "$here/direct" test --silent
else
    echo "==> dashboard skipped (npm not found)"
fi
