param([string]$Truth, [string]$Mode)
$hash = '-'
if ($Mode -eq 'memory') {
    $bytes = [IO.File]::ReadAllBytes('/srv/apps/payload-net8.0/DemoPayload.dll')
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLower()
    [void][Reflection.Assembly]::Load($bytes).GetType('Demo.Payload')::Run()
}
# Written twice: the first pass loads whatever the snapshot code itself needs.
foreach ($pass in 1..2) {
    $lines = @("PROC|$PID|$Mode|$([Environment]::Version)|$hash")
    $lines += [AppDomain]::CurrentDomain.GetAssemblies() | ForEach-Object { "ASM|$($_.GetName().Name)|$(if ($_.IsDynamic) { 'dynamic' } else { $_.Location })" }
    [IO.File]::WriteAllLines($Truth, [string[]]$lines)
}
Start-Sleep 36000
