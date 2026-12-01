# No Docker or real processes: exercise startup against an existing frozen fixture.
$ErrorActionPreference = 'Stop'
$helper = Join-Path (Split-Path -Parent $PSScriptRoot) 'start_local_broker.ps1'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$fixture = Join-Path $repoRoot ('.tmp/broker-startup-tests-' + [guid]::NewGuid().ToString('N'))
$image = 'sha256:' + ('b' * 64)
$workerId = 'a' * 64
$frozen = Join-Path (Join-Path $fixture 'broker-sources') ('b' * 64)
New-Item -ItemType Directory -Force -Path (Join-Path $frozen 'scripts'), (Join-Path $frozen 'backend/analysis') | Out-Null
$broker = Join-Path $frozen 'scripts/run_contained_tools.py'
Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'run_contained_tools.py') -Destination $broker
$brokerHash = (Get-FileHash $broker -Algorithm SHA256).Hash.ToLower()
$parser = Join-Path $frozen 'backend/analysis/contained_tool_parsers.py'
Set-Content -LiteralPath $parser -Value 'accepted parser fixture' -Encoding UTF8
$files = @{'backend/analysis/contained_tool_parsers.py' = (Get-FileHash $parser -Algorithm SHA256).Hash.ToLower()}
@{broker_sha256=$brokerHash; files=$files} | ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath (Join-Path $fixture 'source-manifest.json') -Encoding UTF8
@{worker=$workerId; proxy_image=$image; project='onus-acceptance-current-1ae7e67'} | ConvertTo-Json |
    Set-Content -LiteralPath (Join-Path $fixture 'contained-broker.json') -Encoding UTF8
@{pid=321; worker=$workerId; source=$brokerHash; source_root=$frozen} | ConvertTo-Json |
    Set-Content -LiteralPath (Join-Path $fixture 'broker-state.json') -Encoding UTF8
Set-Content -LiteralPath (Join-Path $frozen 'source-ready.json') -Value '{}' -Encoding UTF8
$global:OnusStartupTestProcess = [pscustomobject]@{ProcessId=321; CommandLine=('python "' + $broker + '" --config "' + (Join-Path $fixture 'contained-broker.json') + '"')}
$global:OnusStartupTestInspectCount = 0
$global:OnusStartupTestStartStopped = $true
function docker {
    param([Parameter(ValueFromRemainingArguments=$true)][object[]]$Arguments)
    if ($Arguments[0] -ne 'inspect') { throw 'Unexpected Docker mutation in read-only startup test' }
    $global:OnusStartupTestInspectCount++
    $global:LASTEXITCODE = 0
    @{Id=$workerId; Image=$image; State=@{Running=(!$global:OnusStartupTestStartStopped -or $global:OnusStartupTestInspectCount -gt 1)};
      Config=@{Labels=@{'com.docker.compose.project'='onus-acceptance-current-1ae7e67';'com.docker.compose.service'='worker'}}} |
        ConvertTo-Json -Depth 5 -Compress
}
function Get-CimInstance { param($Filter); $global:OnusStartupTestProcess }
function Start-Sleep { param($Seconds) }
$failures = 0
try {
    & $helper -RuntimeDirectory $fixture -CheckOnly -WaitForDockerSeconds 8
    if ($global:OnusStartupTestInspectCount -lt 2) { throw 'Stopped worker was not awaited' }
    Write-Output 'PASS: wait includes existing stopped worker'
} catch { $failures++; Write-Output ('FAIL: stopped-worker recovery: ' + $_.Exception.Message) }

$global:OnusStartupTestStartStopped = $false
Set-Content -LiteralPath $parser -Value 'unaccepted parser change' -Encoding UTF8
$refused = $false
try { & $helper -RuntimeDirectory $fixture -CheckOnly } catch { $refused = $true }
if ($refused) { Write-Output 'PASS: unaccepted frozen dependency refused' }
else { $failures++; Write-Output 'FAIL: changed parser accepted by broker readiness' }
if ($failures -gt 0) { exit 1 }

