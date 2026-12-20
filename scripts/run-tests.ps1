# Runs formatting, linting, unit/CLI tests, and a release build.
# Usage: powershell -ExecutionPolicy Bypass -File scripts/run-tests.ps1
$ErrorActionPreference = 'Continue'

Set-Location (Split-Path $PSScriptRoot -Parent)

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "cargo was not found in PATH. Open a new terminal after installing Rust, or add it to PATH."
    exit 1
}

function Invoke-Step {
    param([string]$Label, [scriptblock]$Action)
    Write-Host ""
    Write-Host "== $Label =="
    & $Action
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "FAILED: $Label (exit code $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

Invoke-Step "cargo fmt --check" { cargo fmt --all -- --check }
Invoke-Step "cargo clippy" { cargo clippy --all-targets -- -D warnings }
Invoke-Step "cargo test" { cargo test }
Invoke-Step "cargo build --release" { cargo build --release }

Write-Host ""
Write-Host "All checks passed."
