param([switch]$Uninstall, [ValidateSet('qwen2.5:7b','qwen2.5:3b')][string]$Model = 'qwen2.5:7b')
$ErrorActionPreference = 'Stop'
$taskName = 'ONUS local AI at login'
$helper = Join-Path $PSScriptRoot 'start_local_ai.ps1'
$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing -and -not (@($existing.Actions)[0].Arguments -like '*start_local_ai.ps1*')) {
    throw 'An unrelated scheduled task uses this name.'
}
if ($Uninstall) {
    if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    Write-Output 'ONUS AI login task removed; model files and running server retained.'
    exit 0
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
    -Argument ('-WindowStyle Hidden -NoProfile -File "' + $helper + '" -Model ' + $Model) `
    -WorkingDirectory (Split-Path -Parent $PSScriptRoot)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$trigger.Delay = 'PT20S'
$principal = New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Force -Description 'Start the verified local ONUS AI runtime at login; no scans are submitted.' | Out-Null
Write-Output 'ONUS local AI login task installed.'
