# End-to-end demonstration of Cypher.
# Usage: powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
$ErrorActionPreference = 'Continue'

$root = Split-Path $PSScriptRoot -Parent
$exe = Join-Path $root 'target\release\cypher.exe'

if (-not (Test-Path $exe)) {
    Write-Host "Building release binary first..."
    Push-Location $root
    cargo build --release
    $built = $LASTEXITCODE
    Pop-Location
    if ($built -ne 0) { Write-Host "Build failed."; exit $built }
}

$work = Join-Path $env:TEMP ("cypher-demo-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Cypher {
    param([string]$Arguments, [string]$StdinFile)
    $cmd = "`"$exe`" $Arguments < `"$StdinFile`" 2>&1"
    $output = cmd /c $cmd | Out-String
    return [pscustomobject]@{ Output = $output.Trim(); Code = $LASTEXITCODE }
}

function New-Input {
    param([string]$Name, [string]$Key, [string]$Message)
    $path = Join-Path $work $Name
    $text = $Key + "`n" + $Message
    [System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))
    return $path
}

$message = "The quick brown fox jumps over the lazy dog."
$cipherFile = Join-Path $work 'message.godel'

Write-Host "1) Encrypting with password 'my-secret-key'..."
$enc = Invoke-Cypher "encode `"$cipherFile`"" (New-Input 'enc.txt' 'my-secret-key' $message)
Write-Host $enc.Output
Write-Host ("   file size: {0} bytes" -f (Get-Item $cipherFile).Length)
$header = ([System.IO.File]::ReadAllBytes($cipherFile)[0..23] | ForEach-Object { $_.ToString('x2') }) -join ' '
Write-Host "   first 24 bytes (header: magic + salt):"
Write-Host "   $header"

Write-Host ""
Write-Host "2) Decrypting with the correct password..."
$dec = Invoke-Cypher "decode `"$cipherFile`"" (New-Input 'dec.txt' 'my-secret-key' '')
Write-Host $dec.Output
Write-Host ("   exit code: {0}" -f $dec.Code)

Write-Host ""
Write-Host "3) Decrypting with a different password (must still succeed, with a different message)..."
$other = Invoke-Cypher "decode `"$cipherFile`"" (New-Input 'other.txt' 'different-password' '')
Write-Host $other.Output
Write-Host ("   exit code: {0}" -f $other.Code)

Write-Host ""
Write-Host "4) Encrypting the same message again (fresh salt => different file/permutation)..."
$cipherFile2 = Join-Path $work 'message2.godel'
$enc2 = Invoke-Cypher "encode `"$cipherFile2`"" (New-Input 'enc2.txt' 'my-secret-key' $message)
Write-Host $enc2.Output
$hex1 = ([System.IO.File]::ReadAllBytes($cipherFile) | ForEach-Object { $_.ToString('x2') }) -join ''
$hex2 = ([System.IO.File]::ReadAllBytes($cipherFile2) | ForEach-Object { $_.ToString('x2') }) -join ''
$same = $hex1 -eq $hex2
Write-Host ("   files identical? {0}" -f $same)

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "Demo finished; temp files removed."
