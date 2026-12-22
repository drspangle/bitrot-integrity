#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Python,
    [string]$Settings=(Join-Path $PSScriptRoot 'settings.local.json'),
    [switch]$CheckOnly
)
$ErrorActionPreference='Stop'
$Python=(Get-Item -LiteralPath $Python).FullName
$Settings=(Get-Item -LiteralPath $Settings).FullName
$cfg=Get-Content -LiteralPath $Settings -Raw -Encoding UTF8|ConvertFrom-Json
if($cfg.scan_root -notmatch '^[a-zA-Z]:[\\/]'){throw 'Set scan_root to an absolute local directory.'}
$letter=$cfg.scan_root.Substring(0,1)
$volume=Get-Volume -DriveLetter $letter
if($volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed'){throw 'Expected local fixed NTFS storage'}
$partition=Get-Partition -DriveLetter $letter
$disk=Get-Disk -Number $partition.DiskNumber
if(!$disk.UniqueId -or !$volume.UniqueId){throw 'Cannot pin the disk and filesystem identities'}
$identity=[ordered]@{
    expected_volume_id=$volume.UniqueId
    expected_disk_id=$disk.UniqueId.Trim()
    expected_pool_id=$null
    expected_physical_ids=@()
    storage_kind='Local NTFS'
}
if([string]$disk.BusType -eq 'Spaces' -or [int]$disk.BusType -eq 16){
    $matching=@(Get-VirtualDisk | Where-Object {
        @($_ | Get-Disk | Where-Object Number -eq $disk.Number).Count -gt 0
    })
    if($matching.Count -ne 1){throw 'Cannot identify a unique Storage Spaces virtual disk'}
    $pool=@(Get-StoragePool -VirtualDisk $matching[0])
    if($pool.Count -ne 1 -or !$pool[0].UniqueId){throw 'Cannot identify the storage pool'}
    $members=@($pool[0] | Get-PhysicalDisk | ForEach-Object {$_.UniqueId.Trim()} | Sort-Object)
    if(!$members.Count -or $members -contains '' -or @($members|Sort-Object -Unique).Count -ne $members.Count){throw 'Expected distinct physical disk identities'}
    $identity.expected_pool_id=$pool[0].UniqueId
    $identity.expected_physical_ids=$members
    $identity.storage_kind='Storage Spaces'
}
$root=Join-Path $env:ProgramFiles 'BitrotIntegrity'
$taskPrefix='Bitrot Integrity - '
if($CheckOnly){
    $root=Join-Path $env:TEMP ('BitrotCheck-'+[guid]::NewGuid().ToString('N'))
}else{
    if(!$Python.StartsWith(($env:ProgramFiles+'\'),[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($Python) -ne 'python.exe'){throw 'Select a trusted all-users Python installation under Program Files.'}
    if(Get-ScheduledTask | Where-Object TaskName -Like ($taskPrefix+'*')){throw 'Existing tasks found. See maintenance instructions.'}
    if(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -eq $cfg.dashboard_port){throw 'Dashboard port already in use'}
}
if(Test-Path -LiteralPath $root){throw 'Refusing to overwrite existing installation'}
[void](New-Item -ItemType Directory -Path $root)
$private=Join-Path $root 'Private'
[void](New-Item -ItemType Directory -Path $private)
[void](New-Item -ItemType Directory -Path (Join-Path $root 'Public'))
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in 'S-1-5-18','S-1-5-32-544'){
    $account=New-Object Security.Principal.SecurityIdentifier($sid)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
}
Set-Acl -LiteralPath $private -AclObject $acl
$files='activity.py','alert_controls.py','configure.py','dashboard.py','database.py','health.py','independent_backup.py','native.py','notifications.py','policy.py','progress.py','rolling.py','scanner.py','stability.py','Read-StorageHealth.ps1','Show-DesktopAlerts.ps1'
foreach($file in $files){Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('app\'+$file)) -Destination $root}
$metadata=Join-Path $private 'identity.json'
$identity|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $metadata -Encoding UTF8
& $Python -E -s -S -B (Join-Path $root 'configure.py') $Settings $metadata $root
if($LASTEXITCODE){throw 'Configuration validation failed'}
$report=& $Python -E -s -S -B (Join-Path $root 'health.py') --root $root
if($LASTEXITCODE){throw 'Health query failed'}
$result=$report|ConvertFrom-Json
$result|Select-Object query_ok,safe_to_scan,storage_kind,pool_disks,problems
if(!$result.safe_to_scan){throw 'Investigate the health report before enabling scheduled scans.'}
if($CheckOnly){
    Write-Output "Preflight complete. No tasks registered. Temporary files at $root"
    return
}
& $Python -E -s -S -B (Join-Path $root 'scanner.py') --root $root --mode monitor
if($LASTEXITCODE){throw 'First report failed'}
$system=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$desktop=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$every=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$startup=New-ScheduledTaskTrigger -AtStartup
$daily=New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.AddHours($cfg.scan_start_hour))
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$scanArgs='-E -s -S -B "'+$root+'\scanner.py" --root "'+$root+'" --mode '
function Register-IntegrityTask($Name,$Exe,$Arguments,$Triggers,$Principal,$Limit) {
    $action=New-ScheduledTaskAction -Execute $Exe -Argument $Arguments -WorkingDirectory $root
    $options=New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit $Limit -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName ($taskPrefix+$Name) -Action $action -Trigger $Triggers -Settings $options -Principal $Principal -Description 'Bitrot Integrity'|Out-Null
}
Register-IntegrityTask 'Scan' $Python ($scanArgs+'scan') @($daily,$startup) $system (New-TimeSpan -Hours 24)
Register-IntegrityTask 'Monitor' $Python ($scanArgs+'monitor') $every $system (New-TimeSpan -Minutes 30)
Register-IntegrityTask 'Dashboard' $Python ('-E -s -S -B "'+$root+'\dashboard.py" --root "'+$root+'"') $startup $system ([timespan]::Zero)
Register-IntegrityTask 'Desktop' $ps ('-NoProfile -NonInteractive -WindowStyle Hidden -File "'+$root+'\Show-DesktopAlerts.ps1"') @($every,(New-ScheduledTaskTrigger -AtLogOn -User $desktop.UserId)) $desktop (New-TimeSpan -Minutes 5)
Start-ScheduledTask -TaskName ($taskPrefix+'Dashboard')
Write-Output ('Dashboard at http://127.0.0.1:'+$cfg.dashboard_port+'/')
