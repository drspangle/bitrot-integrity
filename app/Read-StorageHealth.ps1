#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$InstallRoot)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$cfg=Get-Content -Encoding UTF8 -LiteralPath (Join-Path $InstallRoot 'config.json') -Raw | ConvertFrom-Json
$problems=New-Object 'Collections.Generic.List[string]'
$letter=$cfg.scan_root.Substring(0,1)
$safe=$true
$jobs=@()
$diskCount=$null
$eventHoldUntil=$null
$stage='Read volume'
try {
    $volume=Get-Volume -DriveLetter $letter
    if($volume.UniqueId -ne $cfg.expected_volume_id) {
        $problems.Add('monitored volume has a different filesystem identity.');$safe=$false
    }
    if($volume.FileSystem -ne 'NTFS' -or [string]$volume.HealthStatus -ne 'Healthy') {
        $problems.Add('monitored volume filesystem is unhealthy or no longer NTFS.');$safe=$false
    }
    $stage='Read monitored volume partition'
    $partition=Get-Partition -DriveLetter $letter
    $stage='Read monitored volume disk'
    $disk=Get-Disk -Number $partition.DiskNumber
    if($disk.UniqueId.Trim() -ne $cfg.expected_disk_id) {
        $problems.Add('monitored volume no longer maps to the expected disk.');$safe=$false
    }
    if($disk.IsOffline -or [string]$disk.HealthStatus -ne 'Healthy') {
        $problems.Add('monitored volume disk is offline or unhealthy.');$safe=$false
    }
    $poolHealth=[string]$disk.HealthStatus
    $diskCount=1
    if($cfg.expected_pool_id){
    $stage='Read storage pool'
    $pool=Get-StoragePool -UniqueId $cfg.expected_pool_id
    if([string]$pool.HealthStatus -ne 'Healthy' -or @($pool.OperationalStatus | Where-Object {[string]$_ -ne 'OK'}).Count) {
        $problems.Add('The Storage Spaces pool is not healthy.');$safe=$false
    }
    $stage='Read pool disks'
    $physical=@($pool | Get-PhysicalDisk)
    $diskCount=$physical.Count
    $identities=@($physical | ForEach-Object {$_.UniqueId.Trim()} | Sort-Object)
    $expected=@($cfg.expected_physical_ids | Sort-Object)
    if($diskCount -ne $expected.Count -or @(Compare-Object -ReferenceObject $expected -DifferenceObject $identities).Count) {
        $problems.Add('The pool no longer contains the expected physical disks.');$safe=$false
    }
    $unhealthy=@($physical | Where-Object {
        [string]$_.HealthStatus -ne 'Healthy' -or @($_.OperationalStatus | Where-Object {[string]$_ -ne 'OK'}).Count
    })
    if($unhealthy.Count) {$problems.Add(('Pool disks needing attention: '+$unhealthy.Count));$safe=$false}
    $stage='Read storage jobs'
    $jobs=@(Get-StorageJob)
    if($jobs.Count){$safe=$false}
    $poolHealth=[string]$pool.HealthStatus
    }
    # Inspect only new warning/error records, never old maintenance-reset events.
    $since=[DateTime]::Parse($cfg.installed_utc).ToUniversalTime()
    $recent=(Get-Date).ToUniversalTime().AddDays(-1)
    if($recent -gt $since){$since=$recent}
    $stage='Read recent storage events'
    try {
        $events=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$since;Level=@(1,2,3)} -ErrorAction Stop |
            Where-Object {$_.ProviderName -match '^(disk|Ntfs|stornvme|storahci|[A-Za-z0-9_]*SAS[A-Za-z0-9_]*|Microsoft-Windows-(Ntfs|StorageSpaces-Driver|StorPort))$'})
    } catch {
        if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {$events=@()} else {throw}
    }
    if($events.Count) {
        $groups=@($events | Group-Object ProviderName,Id | ForEach-Object {$_.Name+' ('+$_.Count+')'})
        $problems.Add(('New storage warning/error events in the last day: '+($groups -join '; ')))
        # A real storage warning gets priority over optional verification reads.
        $safe=$false
        # Display metadata only: the existing 24-hour safety gate is unchanged.
        $latest=$events | Sort-Object TimeCreated -Descending | Select-Object -First 1
        $eventHoldUntil=$latest.TimeCreated.ToUniversalTime().AddDays(1).ToString('o')
    }
    [ordered]@{query_ok=$true;safe_to_scan=$safe;problems=@($problems);pool_disks=$diskCount;storage_jobs=$jobs.Count;
        volume_health=[string]$volume.HealthStatus;pool_health=$poolHealth;storage_kind=$cfg.storage_kind;event_hold_until_utc=$eventHoldUntil;
        disk_id_matches=($disk.UniqueId.Trim() -eq $cfg.expected_disk_id);checked_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 4 -Compress
} catch {
    # Preserve faults already observed if a later query fails: they must not
    # be hidden by retries of an unrelated, incomplete query.
    $confirmed=@($problems)
    $reason='Windows storage health could not be verified: '+$_.Exception.GetType().Name+' ('+$stage+').'
    [ordered]@{query_ok=$false;safe_to_scan=$false;confirmed_problems=$confirmed;problems=@($confirmed)+@($reason);
        query_error_type=$_.Exception.GetType().Name;query_error_stage=$stage;
        checked_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 4 -Compress
}
