#Requires -Version 5.1
[CmdletBinding()]
param([switch]$TestNotification)
$ErrorActionPreference='Stop'
$installRoot=$PSScriptRoot
$public=Join-Path $installRoot 'Public'
$stateDirectory=Join-Path $env:LOCALAPPDATA 'BitrotIntegrity'
$statePath=Join-Path $stateDirectory 'desktop-state.json'
$port=(Get-Content -LiteralPath (Join-Path $installRoot 'config.json') -Encoding UTF8 -Raw|ConvertFrom-Json).dashboard_port
$reportPath='http://127.0.0.1:'+([int]$port)+'/'
if(-not (Test-Path -LiteralPath $stateDirectory)){[void][IO.Directory]::CreateDirectory($stateDirectory)}
$lock=New-Object Threading.Mutex($false,'Local\BitrotIntegrityDesktop')
if(-not $lock.WaitOne(0)){$lock.Dispose();exit 0}
try {
    $seen=@()
    if(Test-Path -LiteralPath $statePath){try {$seen=@((Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json).seen)}catch{}}
    $new=@()
    $activeIds=@()
    if($TestNotification) {
        $new=@([pscustomobject]@{occurrence='setup';title='Volume integrity notifications are ready';body='This is a desktop notification test. Click to open the status report.'})
    } else {
        $source=Join-Path $public 'notifications.json'
        if(-not (Test-Path -LiteralPath $source)){exit 0}
        $status=Get-Content -LiteralPath $source -Raw | ConvertFrom-Json
        $active=@($status.incidents)
        if($status.email_problem) {
            $hash=[Security.Cryptography.SHA256]::Create()
            try {$id='email-'+([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($status.email_problem))).Replace('-',''))}finally{$hash.Dispose()}
            $active+=@([pscustomobject]@{occurrence=$id;title='Integrity email delivery needs attention';body=$status.email_problem})
        }
        $activeIds=@($active | ForEach-Object {$_.occurrence})
        $new=@($active | Where-Object {$_.occurrence -notin $seen -and -not $_.acknowledged})
        if(-not $new.Count){exit 0}
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $icon=New-Object Windows.Forms.NotifyIcon
    $icon.Icon=[Drawing.SystemIcons]::Information
    $icon.Text='Volume Integrity Status'
    $icon.Visible=$true
    $icon.BalloonTipTitle=if($new.Count -eq 1){$new[0].title}else{'Volume integrity: '+$new.Count+' issues need attention'}
    $icon.BalloonTipText=if($TestNotification){$new[0].body}else{'Open the status report for details. Your files have not been modified.'}
    $icon.BalloonTipIcon=if($TestNotification){[Windows.Forms.ToolTipIcon]::Info}else{[Windows.Forms.ToolTipIcon]::Warning}
    $script:shown=$false
    $icon.add_BalloonTipShown({$script:shown=$true})
    $icon.add_BalloonTipClicked({Start-Process -FilePath $reportPath})
    $icon.add_DoubleClick({Start-Process -FilePath $reportPath})
    $context=New-Object Windows.Forms.ApplicationContext
    $timer=New-Object Windows.Forms.Timer
    $timer.Interval=30000
    $timer.add_Tick({$timer.Stop();$context.ExitThread()})
    try {
        $timer.Start()
        $icon.ShowBalloonTip(10000)
        [Windows.Forms.Application]::Run($context)
    } finally {
        $icon.Visible=$false;$icon.Dispose();$timer.Dispose();$context.Dispose()
    }
    $result=[ordered]@{attempted_utc=[DateTime]::UtcNow.ToString('o');windows_reported_shown=$script:shown;test=[bool]$TestNotification}
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stateDirectory 'desktop-result.json') -Encoding UTF8
    if(-not $TestNotification -and $script:shown) {
        # Bound the per-user list to active incidents; resolved incidents need no review.
        [ordered]@{seen=$activeIds;updated_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 3 |
            Set-Content -LiteralPath $statePath -Encoding UTF8
    }
} finally {$lock.ReleaseMutex();$lock.Dispose()}
