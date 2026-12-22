#Requires -Version 5.1
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Server,[Parameter(Mandatory)][string]$Sender,
      [Parameter(Mandatory)][string]$Recipient,[ValidateRange(1,65535)][int]$Port=465)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$root=Join-Path $env:ProgramFiles 'BitrotIntegrity'
$private=Join-Path $root 'Private'
$python=(Get-ScheduledTask -TaskName 'Bitrot Integrity - Monitor').Actions[0].Execute
$password=Read-Host 'SMTP app password' -AsSecureString
$bytes=[Text.Encoding]::UTF8.GetBytes(([Net.NetworkCredential]::new('',$password)).Password)
try {
    $protected=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
    [IO.File]::WriteAllBytes((Join-Path $private 'email-password.dpapi'),$protected)
}finally{[array]::Clear($bytes,0,$bytes.Length);$password.Dispose()}
@{server=$Server;port=$Port;sender=$Sender;username=$Sender;recipient=$Recipient}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $private 'email.json') -Encoding UTF8
& $python -E -s -S -B (Join-Path $root 'notifications.py') --root $root --test-email
if($LASTEXITCODE){throw 'Test failed. Correct the saved settings and retry.'}
