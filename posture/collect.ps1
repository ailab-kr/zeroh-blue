# Read-only facts about this PC. Changes nothing, sends nothing. No file contents, no tokens.
$ErrorActionPreference = 'SilentlyContinue'
$f = [ordered]@{}
function Read-Reg($path, $name) { $v = (Get-ItemProperty $path -Name $name).$name; if ($null -eq $v) { $null } else { $v } }
function Try-Get($sb) { try { & $sb } catch { $null } }
$mp = Try-Get { Get-MpComputerStatus -ErrorAction Stop }
$f.defender = if ($mp) { [ordered]@{ av = $mp.AntivirusEnabled; realtime = $mp.RealTimeProtectionEnabled; tamper = $mp.IsTamperProtected; sig_age_days = [int]$mp.AntivirusSignatureAge } } else { $null }
$pref = Try-Get { Get-MpPreference -ErrorAction Stop }
# without admin rights exclusions are hidden as a 'must be an administrator' string
$f.defender_exclusions = if ($pref) { $e = @($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ }; if ($e -match 'N/A') { $null } else { @($e).Count } } else { $null }
$f.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; on = ([string]$_.Enabled -eq 'True') } })
$f.network_public = @(Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory })
$f.rdp = $($v = Read-Reg 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'; if ($null -eq $v) { $null } else { $v -eq 0 })
$f.sshd = ((Get-Service sshd).Status -eq 'Running')
$f.smb1 = Try-Get { (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol }
$f.uac = $($v = Read-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'; if ($null -eq $v) { $null } else { $v -eq 1 })
$f.smart_app_control = Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
$f.listen = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1)' } | ForEach-Object { [ordered]@{ addr = [string]$_.LocalAddress; port = [int]$_.LocalPort; proc = [string](Get-Process -Id $_.OwningProcess).ProcessName } } | Sort-Object { $_.port } -Unique)
$hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
$f.last_update_days = if ($hf) { [int]((Get-Date) - $hf.InstalledOn).TotalDays } else { $null }
$f.admin_session = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
$f.bitlocker = Try-Get { [string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus }
$f.auto_logon = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon -eq '1')
$f.wsl_kernel = [string](((wsl.exe -e uname -r) -join '') -replace "`0", '')
# agent settings: counts and modes only
$ag = [ordered]@{}
foreach ($p in "$env:USERPROFILE\.claude\settings.json", "$env:USERPROFILE\.claude\settings.local.json") {
  if (Test-Path $p) {
    $j = Try-Get { Get-Content $p -Raw | ConvertFrom-Json }
    $ag[(Split-Path $p -Leaf)] = [ordered]@{ readable = [bool]$j; default_mode = [string]$j.permissions.defaultMode; allow = @($j.permissions.allow | Where-Object { $_ }).Count
      allow_wide = @($j.permissions.allow | Where-Object { $_ -match '^(Bash|PowerShell)(\(\*\)|\(:\*\))?$' }).Count; deny = @($j.permissions.deny | Where-Object { $_ }).Count; hooks = @($j.hooks.PSObject.Properties.Name | Where-Object { $_ }).Count
      skip_prompt = [bool]$j.skipDangerousModePermissionPrompt }
  }
}
$f.agent = $ag
# who besides the owner, SYSTEM and Administrators can read credential files (ACL only, contents not read)
$f.cred_acl_wide = @("$env:USERPROFILE\.ssh", "$env:USERPROFILE\.claude\.credentials.json", "$env:USERPROFILE\.claude.json", "$env:APPDATA\GitHub CLI\hosts.yml" | Where-Object { Test-Path $_ } | Where-Object {
  @((Get-Acl $_).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and [string]$_.IdentityReference -match 'Everyone|Authenticated Users|BUILTIN\\Users|BUILTIN\\사용자|INTERACTIVE' }).Count -gt 0 } | ForEach-Object { Split-Path $_ -Leaf })
$f | ConvertTo-Json -Depth 6
