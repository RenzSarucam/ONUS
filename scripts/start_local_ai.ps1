param(
    [string]$RuntimeDirectory = 'D:/ONUS-current-local/ai',
    [ValidateSet('qwen2.5:7b','qwen2.5:3b')][string]$Model = 'qwen2.5:7b',
    [switch]$CheckOnly,
    [switch]$StartOnly
)
$ErrorActionPreference = 'Stop'
$binaryRoot = [IO.Path]::GetFullPath((Join-Path $RuntimeDirectory 'runtime'))
$binary = Join-Path $binaryRoot 'ollama.exe'
$manifest = Get-Content -LiteralPath (Join-Path $binaryRoot 'runtime-manifest.json') -Raw | ConvertFrom-Json
foreach ($entry in $manifest.files.PSObject.Properties) {
    $file = [IO.Path]::GetFullPath((Join-Path $binaryRoot $entry.Name))
    if (-not $file.StartsWith(([IO.Path]::GetFullPath($binaryRoot) + '\'), [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $file) -or
        (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower() -ne $entry.Value.sha256) {
        throw 'Local AI runtime differs from its accepted manifest.'
    }
}
$mutex = [Threading.Mutex]::new($false, 'Global\ONUS.LocalAI')
$acquired = $false
try {
    $acquired = $mutex.WaitOne(10000)
    if (-not $acquired) { throw 'Another local AI startup is running.' }
    $processes = @(Get-CimInstance Win32_Process -Filter "name = 'ollama.exe'" | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath.Equals($binary, [StringComparison]::OrdinalIgnoreCase) -and
        $_.CommandLine -match '\bserve\b'
    })
    if ($processes.Count -gt 1) { throw 'Multiple local AI servers require inspection.' }
    $acceptedPid = if ($processes.Count -eq 1) { [int]$processes[0].ProcessId } else { 0 }
    if ($processes.Count -eq 0) {
        if ($CheckOnly) { throw 'Local AI server is not running.' }
        $settings = @{
            OLLAMA_HOST='127.0.0.1:11434'; OLLAMA_MODELS=(Join-Path $RuntimeDirectory 'models')
            OLLAMA_NUM_PARALLEL='1'; OLLAMA_MAX_LOADED_MODELS='1'; OLLAMA_KEEP_ALIVE='0'
            OLLAMA_NO_CLOUD='1'; OLLAMA_CONTEXT_LENGTH='8192'; OLLAMA_MAX_QUEUE='4'
            OLLAMA_VULKAN='0'
            LLAMA_ARG_REPACK='0'
        }
        $previous = @{}
        try {
            foreach ($key in $settings.Keys) {
                $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
                [Environment]::SetEnvironmentVariable($key, $settings[$key], 'Process')
            }
            New-Item -ItemType Directory -Force -Path $RuntimeDirectory | Out-Null
            $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            $launched = Start-Process -FilePath $binary -ArgumentList 'serve' -WindowStyle Hidden -PassThru `
                -RedirectStandardOutput (Join-Path $RuntimeDirectory ($stamp+'.stdout.log')) `
                -RedirectStandardError (Join-Path $RuntimeDirectory ($stamp+'.stderr.log'))
            $acceptedPid = $launched.Id
        } finally {
            foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
        }
    }
    for ($attempt=0; $attempt -lt 30; $attempt++) {
        try { $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2; break }
        catch { if ($CheckOnly -or $attempt -eq 29) { throw }; Start-Sleep -Seconds 1 }
    }
    $listeners = @(Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction Stop)
    if (-not (Get-Process -Id $acceptedPid -ErrorAction SilentlyContinue) -or $listeners.Count -eq 0 -or
        @($listeners | Where-Object { $_.OwningProcess -ne $acceptedPid -or
             $_.LocalAddress -notin @('127.0.0.1', '::1') }).Count -gt 0) {
        throw 'AI listener is not owned by the accepted local-only server.'
    }
    if (-not $StartOnly -and -not (@($tags.models | ForEach-Object { $_.name }) -contains $Model)) {
        throw 'Configured Qwen model is not installed yet.'
    }
    Write-Output 'Local ONUS AI server ready; accepted CPU runtime, loopback binding.'
} finally {
    if ($acquired) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
