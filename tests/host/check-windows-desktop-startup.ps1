# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong

param(
    [Parameter(Mandatory = $true)]
    [string]$ExecutablePath
)

$resolvedPath = (Resolve-Path -LiteralPath $ExecutablePath).Path
$workingDirectory = Split-Path -Parent $resolvedPath
$temporaryName = "suf2-desktop-smoke-$([Guid]::NewGuid().ToString('N'))"
$stdoutPath = Join-Path ([IO.Path]::GetTempPath()) "$temporaryName.out"
$stderrPath = Join-Path ([IO.Path]::GetTempPath()) "$temporaryName.err"
$smokeVariable = "SUF2_DESKTOP_STARTUP_SMOKE"
$previousSmokeValue = [Environment]::GetEnvironmentVariable(
    $smokeVariable, [EnvironmentVariableTarget]::Process)
$process = $null

try {
    [Environment]::SetEnvironmentVariable($smokeVariable, "1", [EnvironmentVariableTarget]::Process)
    $process = Start-Process -FilePath $resolvedPath -WorkingDirectory $workingDirectory -PassThru `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    [Environment]::SetEnvironmentVariable(
        $smokeVariable, $previousSmokeValue, [EnvironmentVariableTarget]::Process)
    if ($process.WaitForExit(15000)) {
        $stdout = Get-Content -LiteralPath $stdoutPath -Raw -ErrorAction SilentlyContinue
        $stderr = Get-Content -LiteralPath $stderrPath -Raw -ErrorAction SilentlyContinue
        throw "Desktop app exited during startup (code $($process.ExitCode)).`n$stdout`n$stderr"
    }

    $stdout = Get-Content -LiteralPath $stdoutPath -Raw -ErrorAction SilentlyContinue
    $stderr = Get-Content -LiteralPath $stderrPath -Raw -ErrorAction SilentlyContinue
    if ($stdout -notmatch "(?m)^SUF2_DESKTOP_STARTUP_SMOKE_READY\s*$") {
        throw "Desktop app stayed alive without confirming its native window opened.`n$stdout`n$stderr"
    }

    Write-Output "Windows native desktop startup completed successfully."
}
finally {
    [Environment]::SetEnvironmentVariable(
        $smokeVariable, $previousSmokeValue, [EnvironmentVariableTarget]::Process)
    if ($null -ne $process) {
        $process.Refresh()
        if (-not $process.HasExited) {
            $process.Kill($true)
            if (-not $process.WaitForExit(5000)) {
                throw "Could not stop the Windows desktop smoke-test process."
            }
        }
        $process.Dispose()
    }

    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
