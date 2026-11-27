param(
    [string]$RuntimeDirectory = 'D:/ONUS-current-local',
    [switch]$CheckOnly,
    [ValidateRange(0, 900)][int]$WaitForDockerSeconds = 0
)

$ErrorActionPreference = 'Stop'
$configPath = Join-Path $RuntimeDirectory 'contained-broker.json'
$statePath = Join-Path $RuntimeDirectory 'broker-state.json'
$manifest = Get-Content -LiteralPath (Join-Path $RuntimeDirectory 'source-manifest.json') -Raw | ConvertFrom-Json
$backendEntries = @($manifest.files.PSObject.Properties | Where-Object { $_.Name.StartsWith('backend/') })
if ($manifest.broker_sha256 -notmatch '^[a-f0-9]{64}$' -or $backendEntries.Count -eq 0) {
    throw 'Accepted broker source manifest is incomplete.'
}
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$mutexKey = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(
    [Text.Encoding]::UTF8.GetBytes([IO.Path]::GetFullPath($RuntimeDirectory).ToLowerInvariant()))).Replace('-', '')
$mutex = [Threading.Mutex]::new($false, ('Global\ONUS.Broker.' + $mutexKey))
$acquired = $false
try {
try { $acquired = $mutex.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $acquired = $true }
if (-not $acquired) { throw 'Another broker recovery is in progress.' }

$deadline = [DateTime]::UtcNow.AddSeconds($WaitForDockerSeconds)
do {
    try {
        $workerJson = & docker inspect 'onus-acceptance-current-1ae7e67-worker-1' 2>$null
        $dockerCode = $LASTEXITCODE
    } catch { $dockerCode = 1 }
    if ($dockerCode -eq 0) {
        $worker = @($workerJson | ConvertFrom-Json)[0]
        if ($worker.Config.Labels.'com.docker.compose.project' -ne $config.project -or
            $worker.Config.Labels.'com.docker.compose.service' -ne 'worker' -or
            $worker.Image -ne $config.proxy_image -or $worker.Image -notmatch '^sha256:[a-f0-9]{64}$') {
            throw 'Current worker identity/image differs from the accepted local broker profile.'
        }
        if ($worker.State.Running) { break }
    }
    if ([DateTime]::UtcNow -ge $deadline) { throw 'Local ONUS worker is unavailable.' }
    Start-Sleep -Seconds 3
} while ($true)

# Freeze the entire deployed backend import tree, not just the broker entrypoint.
# Development changes in this checkout then cannot alter the running broker.
$frozenRoot = Join-Path (Join-Path $RuntimeDirectory 'broker-sources') $worker.Image.Substring(7)
$brokerPath = Join-Path $frozenRoot 'scripts/run_contained_tools.py'
$readyPath = Join-Path $frozenRoot 'source-ready.json'
if (-not (Test-Path -LiteralPath $readyPath)) {
    if ($CheckOnly) { throw 'Frozen deployed broker source is not prepared.' }
    New-Item -ItemType Directory -Force -Path (Join-Path $frozenRoot 'backend'), (Join-Path $frozenRoot 'scripts') | Out-Null
    & docker cp ($worker.Id + ':/app/backend/.') (Join-Path $frozenRoot 'backend')
    if ($LASTEXITCODE -ne 0) { throw 'Cannot freeze deployed backend source.' }
    # The deployed image contains backend modules, while its host-only broker
    # entrypoint is accepted separately by hash in the deployment manifest.
    $acceptedEntrypoint = Join-Path $PSScriptRoot 'run_contained_tools.py'
    if ((Get-FileHash -LiteralPath $acceptedEntrypoint -Algorithm SHA256).Hash.ToLower() -ne $manifest.broker_sha256) {
        throw 'Local broker entrypoint differs from the accepted deployment.'
    }
    Copy-Item -LiteralPath $acceptedEntrypoint -Destination $brokerPath
}
$brokerHash = (Get-FileHash -LiteralPath $brokerPath -Algorithm SHA256).Hash.ToLower()
if ($brokerHash -ne $manifest.broker_sha256) { throw 'Frozen broker source differs from the accepted deployment.' }
foreach ($entry in $backendEntries) {
    if ($entry.Name.Split('/') -contains '..') { throw 'Invalid deployed source path.' }
    $filePath = Join-Path $frozenRoot $entry.Name
    if (-not (Test-Path -LiteralPath $filePath) -or
        (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLower() -ne $entry.Value) {
        throw ('Frozen deployed dependency differs: ' + $entry.Name)
    }
}
if (-not (Test-Path -LiteralPath $readyPath)) {
    @{image=$worker.Image; broker_sha256=$brokerHash} | ConvertTo-Json |
        Set-Content -LiteralPath $readyPath -Encoding UTF8
}

$configNeedle = [IO.Path]::GetFullPath($configPath).Replace('\', '/')
$existing = @(Get-CimInstance Win32_Process -Filter "name = 'python.exe'" | Where-Object {
    $_.CommandLine -and $_.CommandLine -match 'run_contained_tools\.py' -and
    $_.CommandLine.Replace('\', '/').IndexOf($configNeedle, [StringComparison]::OrdinalIgnoreCase) -ge 0
})
$state = if (Test-Path -LiteralPath $statePath) {
    Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
} else { $null }
if ($existing.Count -gt 0) {
    if ($existing.Count -ne 1 -or -not $state -or
        $existing[0].ProcessId -ne $state.pid -or
        $state.worker -ne $worker.Id -or $state.source -ne $brokerHash -or
        $state.source_root -ne $frozenRoot -or
        $existing[0].CommandLine.Replace('\', '/').IndexOf($brokerPath.Replace('\', '/'), [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw 'A broker process exists with unverified state; refusing a duplicate.'
    }
    Write-Output 'Contained broker ready: one existing process, current worker and accepted source.'
    exit 0
}
if ($CheckOnly) { throw 'Contained broker unavailable: no running host process.' }

$config.worker = $worker.Id
$config | ConvertTo-Json | Set-Content -LiteralPath $configPath -Encoding UTF8
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$pythonPath = (Get-Command python -ErrorAction Stop).Source
$arguments = '"' + $brokerPath + '" --config "' + $configPath + '"'
$process = Start-Process -FilePath $pythonPath -ArgumentList $arguments -WindowStyle Hidden -PassThru `
    -WorkingDirectory $frozenRoot `
    -RedirectStandardOutput (Join-Path $RuntimeDirectory "broker-$stamp.stdout.log") `
    -RedirectStandardError (Join-Path $RuntimeDirectory "broker-$stamp.stderr.log")
Start-Sleep -Seconds 2
$process.Refresh()
if ($process.HasExited) { throw 'Contained broker refused startup; inspect its private log.' }
@{pid=$process.Id; worker=$worker.Id; source=$brokerHash; source_root=$frozenRoot} | ConvertTo-Json |
    Set-Content -LiteralPath $statePath -Encoding UTF8
$process.Id | Set-Content -LiteralPath (Join-Path $RuntimeDirectory 'broker.pid')
Write-Output 'Contained broker recovered: current worker and accepted source; application services unchanged.'
} finally {
    if ($acquired) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
