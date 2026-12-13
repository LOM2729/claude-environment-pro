# Windows PowerShell 5.1, administrator. No change to defaults or existing app rules.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('install','status','uninstall')] [string] $Action,
  [Parameter(Mandatory)][string] $Policy,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')] [string] $Sha256,
  [switch] $ConfirmScope
)
$ErrorActionPreference = 'Stop'
if ($Action -ne 'status' -and !$ConfirmScope) { throw 'Confirm app scope and recovery first' }
$bytes = [IO.File]::ReadAllBytes($Policy)
if ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-','') -ne $Sha256) { throw 'Policy changed' }
$plan = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
if ($plan.name -notmatch '^ClaudeExitLock-[0-9a-f]{24}$' -or $plan.apps.Count -notin @(1,2)) { throw 'Invalid policy' }
$expected = @()
foreach ($app in $plan.apps) {
  if ($app.program -notmatch '^[a-z]:\\[^:*?"<>|%\r\n]+\\claude\.exe$' -or $app.program.Contains('..') -or [IO.Path]::GetFullPath($app.program) -ne $app.program) { throw 'Exact native Claude.exe required' }
  if ($Action -eq 'install' -and (Get-FileHash -LiteralPath $app.program -Algorithm SHA256).Hash -ne $app.hash) { throw 'Recheck binary' }
  $expected += [PSCustomObject]@{ Id=($plan.name + '-' + $expected.Count); App=$app.program }
}
# Only this program, all protocols, external IPv4 and IPv6. Keep loopback for the local proxy.
$outside = @('0.0.0.1-126.255.255.255','128.0.0.0-255.255.255.254','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
function Read-ScopedRule($item,$store) {
  # Never mistake a permissions/provider error for an absent rule.
  try { $rule = Get-NetFirewallRule -PolicyStore $store -Name $item.Id -ErrorAction Stop }
  catch {
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound' -and $_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { return }
    throw
  }
  if ($rule) {
    $app = ($rule | Get-NetFirewallApplicationFilter).Program
    if ($rule.Group -cne $plan.name -or $app -ne $item.App -or $rule.Description -ne $Sha256 -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block') { throw 'Rule ownership mismatch' }
  }
  return $rule
}
if ($Action -ne 'uninstall') {
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if ($profiles.Count -lt 3 -or ($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' })) { throw 'Firewall profile disabled or managed; cannot verify' }
}
# Check every target before removing any of them. Do not remove a hand-edited rule.
if ($Action -eq 'uninstall') {
  foreach ($item in $expected) {
    foreach ($store in @('PersistentStore','ActiveStore')) {
      $owned = Read-ScopedRule $item $store
      if ($owned) {
        $actual = @(($owned | Get-NetFirewallAddressFilter).RemoteAddress)
        if ((Compare-Object $outside $actual) -or ($owned | Get-NetFirewallPortFilter).Protocol -ne 'Any' -or $owned.Profile -ne 'Any') {
          throw 'Firewall scope changed; manual review required'
        }
      }
    }
  }
}
$created = @()
try {
  foreach ($item in $expected) {
    $rule = Read-ScopedRule $item 'PersistentStore'
    if ($Action -eq 'uninstall') {
      if ($rule) { Remove-NetFirewallRule -Name $item.Id -PolicyStore PersistentStore }
      if ((Read-ScopedRule $item 'PersistentStore') -or (Read-ScopedRule $item 'ActiveStore')) { throw 'Removal incomplete' }
      continue
    }
    if (!$rule -and $Action -eq 'install') {
      New-NetFirewallRule -PolicyStore PersistentStore -Name $item.Id -DisplayName $item.Id -Description $Sha256 -Group $plan.name -Direction Outbound -Action Block -Enabled True -Profile Any -Program $item.App -Protocol Any -RemoteAddress $outside | Out-Null
      $created += $item
    }
    $active = Read-ScopedRule $item 'ActiveStore'
    if (!$active -or $active.Enabled -ne 'True' -or $active.Profile -ne 'Any' -or ($active | Get-NetFirewallPortFilter).Protocol -ne 'Any') { throw 'Rule not effective' }
    $ranges = @(($active | Get-NetFirewallAddressFilter).RemoteAddress)
    if (Compare-Object $outside $ranges) { throw 'Check effective address ranges' }
  }
} catch {
  foreach ($item in $created) {
    if (Read-ScopedRule $item 'PersistentStore') { Remove-NetFirewallRule -Name $item.Id -PolicyStore PersistentStore }
  }
  throw
}
if ($Action -eq 'uninstall') { 'Scoped firewall rules absent' } else { 'Scoped rules present. Traffic testing still required.' }
