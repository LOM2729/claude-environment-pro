param([ValidateSet('install','uninstall','status')]$Action, $Record, $Digest)
$ErrorActionPreference = 'Stop'
$who = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal($who)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use non-elevated customer account' }
$bytes = [IO.File]::ReadAllBytes($Record)
if ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-','') -ne $Digest) { throw 'Template changed' }
$r = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
$name = 'ClaudeExitLock'
function Get-ExactTask {
  $t = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $name }
  if ($t) {
    if ($t.Principal.UserId -notin @($who.Name,$who.User.Value) -or $t.Actions.Count -ne 1 -or $t.Actions[0].Execute -ne $r.program -or $t.Actions[0].Arguments -cne $r.arguments) { throw 'Unrelated task' }
  }
  return $t
}
$t = Get-ExactTask
if ($Action -eq 'install') {
  if ($t) { throw 'Task exists' }
  $a = New-ScheduledTaskAction -Execute $r.program -Argument $r.arguments
  $p = New-ScheduledTaskPrincipal -UserId $who.Name -LogonType Interactive -RunLevel Limited
  $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $who.Name
  Register-ScheduledTask -TaskName $name -TaskPath '\' -Principal $p -Action $a -Settings $s -Trigger $trigger | Out-Null
  $t = Get-ExactTask
  if (!$t) { throw 'Task missing' }
  Start-ScheduledTask -InputObject $t
} elseif ($Action -eq 'uninstall' -and $t) {
  Stop-ScheduledTask -InputObject $t
  Unregister-ScheduledTask -InputObject $t -Confirm:$false
  if (Get-ExactTask) { throw 'Task still present' }
  'removed'
  exit
}
if ($t) { 'registered' } else { 'absent' }
