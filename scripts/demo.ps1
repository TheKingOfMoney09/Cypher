# End-to-end text-only demonstration of Cypher.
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

function Invoke-CypherText {
    param([string]$Mode, [string]$InputText)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $Mode
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $utf8 = New-Object System.Text.UTF8Encoding($false)

    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $writer = New-Object System.IO.StreamWriter($p.StandardInput.BaseStream, $utf8)
    $writer.Write($InputText)
    $writer.Flush()
    $writer.Close()
    $p.WaitForExit()

    return [pscustomobject]@{
        Output = $outTask.Result
        Error  = $errTask.Result.Trim()
        Code   = $p.ExitCode
    }
}

function Show-Short {
    param([string]$Text, [int]$Keep = 48)
    $flat = $Text.Trim()
    if ($flat.Length -le $Keep * 2) { return $flat }
    return ($flat.Substring(0, $Keep) + ' ... ' + $flat.Substring($flat.Length - $Keep))
}

$message = "The quick brown fox jumps over the lazy dog."
$correctKey = 'my-secret-key'
$wrongKey = 'different-password'

Write-Host "1) Encode as one giant decimal number (text only, no file):"
$num = Invoke-CypherText 'encode-number' ($correctKey + "`n" + $message)
$number = $num.Output.Trim()
Write-Host ("   {0}" -f (Show-Short $number))
Write-Host ("   length: {0:N0} decimal digits | {1}" -f $number.Length, $num.Error)

Write-Host ""
Write-Host "2) Decode that number with the correct password:"
$dec = Invoke-CypherText 'decode-number' ($correctKey + "`n" + $number)
Write-Host ("   {0}" -f $dec.Output)
Write-Host ("   exit code: {0} | {1}" -f $dec.Code, $dec.Error)

Write-Host ""
Write-Host "3) Decode the same number with a different password (still succeeds, different message):"
$other = Invoke-CypherText 'decode-number' ($wrongKey + "`n" + $number)
Write-Host ("   {0}" -f $other.Output)
Write-Host ("   exit code: {0} | {1}" -f $other.Code, $other.Error)

Write-Host ""
Write-Host "4) Encode as Base64 text:"
$b64 = Invoke-CypherText 'encode-base64' ($correctKey + "`n" + $message)
$base64 = $b64.Output.Trim()
Write-Host ("   {0}" -f (Show-Short $base64))
Write-Host ("   length: {0:N0} characters | {1}" -f $base64.Length, $b64.Error)

$decB64 = Invoke-CypherText 'decode-base64' ($correctKey + "`n" + $base64)
Write-Host ("   decode (correct key): {0}  [exit {1}]" -f $decB64.Output, $decB64.Code)
$otherB64 = Invoke-CypherText 'decode-base64' ($wrongKey + "`n" + $base64)
Write-Host ("   decode (wrong key):   {0}  [exit {1}]" -f $otherB64.Output, $otherB64.Code)

Write-Host ""
Write-Host "5) Encode the same message twice: fresh random salt gives different text each time:"
$num2 = Invoke-CypherText 'encode-number' ($correctKey + "`n" + $message)
$sameNumber = ($num2.Output.Trim() -eq $number)
Write-Host ("   giant numbers identical? {0}" -f $sameNumber)

Write-Host ""
Write-Host "Demo finished; no files were created."
