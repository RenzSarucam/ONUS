param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$taskName = 'ONUS contained broker at login'
$helper = Join-Path $PSScriptRoot 'start_local_broker.ps1'
$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing -and -not (@($existing.Actions)[0].Arguments -like '*start_local_broker.ps1*')) {
    throw 'An unrelated scheduled task uses this name; leaving it unchanged.'
}
if ($Uninstall) {
    if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    Write-Output 'ONUS broker login task removed; running applications and broker unchanged.'
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
    -Argument ('-NoProfile -File "' + $helper + '" -WaitForDockerSeconds 600') `
    -WorkingDirectory (Split-Path -Parent $PSScriptRoot)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$trigger.Delay = 'PT30S'
$principal = New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 12) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force `
    -Description 'Restore the verified ONUS host broker after login; wait for the current local Docker worker. Does not submit or retry scans.' | Out-Null
Write-Output 'ONUS broker login task installed for the current interactive user.'
