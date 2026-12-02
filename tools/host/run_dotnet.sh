#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Run the Avalonia package builder without arguments, or the .NET CLI with arguments.
# Usage: tools/host/run_dotnet.sh pack --input app.elf --output app.suf2 --key key.pem \
#            --product EXAMPLE --key-id 1 --family 0xe48bff56 --base 0x10011000
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../host" && pwd)
proj=$here/dotnet/src/Suf2.App/Suf2.App.csproj
dll=$here/dotnet/src/Suf2.App/bin/Release/net10.0/suf2.dll
command -v dotnet >/dev/null || { echo "error: .NET SDK 10 not found" >&2; exit 1; }
dotnet build "$proj" -c Release --nologo -v quiet >&2
exec dotnet "$dll" "$@"
