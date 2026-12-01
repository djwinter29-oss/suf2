#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
# Run the Avalonia dashboard without arguments, or the .NET CLI when arguments are supplied.
# Usage: tools/host/run_dotnet.sh pack --input app.elf --output app.suf2 --key key.pem \
#            --product EXAMPLE --key-id 1 --family 0xe48bff56 --base 0x10011000
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../host" && pwd)
proj=$here/dotnet/suf2.slnx
dll=$here/dotnet/suf2/bin/Release/net10.0/suf2.dll
command -v dotnet >/dev/null || { echo "error: .NET SDK 10 not found" >&2; exit 1; }
if [[ ! -f $dll ]] || find "$here/dotnet/suf2" "$here/dotnet/tests" -type f \
    \( -name '*.cs' -o -name '*.axaml' -o -name '*.csproj' -o -name '*.slnx' \) \
    -newer "$dll" -print -quit | grep -q .; then
    dotnet build "$proj" -c Release --nologo -v quiet >&2
fi
exec dotnet "$dll" "$@"
