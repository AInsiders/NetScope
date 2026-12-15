[CmdletBinding()]
param (
    [Parameter(Mandatory=$true)][string]$Winres,
    [string]$WixDirectory,
    [string]$Destination
)
$ErrorActionPreference='Stop'
$source=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Winres=(Resolve-Path -LiteralPath $Winres).Path
if($WixDirectory){$WixDirectory=(Resolve-Path -LiteralPath $WixDirectory).Path}
if(!$Destination){$Destination=Join-Path $source 'build\desktop-x64'}
if(Test-Path -LiteralPath $Destination){throw 'Choose a fresh destination directory.'}
$targetDir=(New-Item -ItemType Directory -Path $Destination).FullName
$env:GOWORK='off'
$env:GOFLAGS='-buildvcs=false'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:CGO_ENABLED='0'
$env:PYTHONUTF8='1'
$env:NETSCOPE_COMPANION_TEST=''
$env:NETSCOPE_PRIVATE_TEST=''
$env:NETSCOPE_TEST_DIALOG=''
$env:NETSCOPE_TEST_SNORT=''
$env:NETSCOPE_TEST_SNORT_CONFIG=''
$env:NETSCOPE_STRESS='1'
function Confirm-NetScopeTool([string]$Name){
 if($LASTEXITCODE -ne 0){throw "$Name exited with status $LASTEXITCODE"}
}
Push-Location -LiteralPath $source
try{
 & python.exe scripts/verify_snapshot.py
 Confirm-NetScopeTool 'Threat data integrity check'
 Push-Location -LiteralPath 'web'
 try{
  & npm.cmd ci --ignore-scripts --no-fund
  Confirm-NetScopeTool 'npm ci'
  & node.exe scripts/check-file.mjs
  Confirm-NetScopeTool 'Local file reader test'
  & npm.cmd run build
  Confirm-NetScopeTool 'React build'
 }finally{Pop-Location}
 & go.exe mod verify
 Confirm-NetScopeTool 'Module integrity check'
 & $Winres make --arch amd64 --in packaging/windows/winres.json
 Confirm-NetScopeTool 'Windows resources'
 & python.exe scripts/notices.py
 Confirm-NetScopeTool 'Third-party notices'
 & go.exe vet -tags 'desktop,production' ./...
 Confirm-NetScopeTool 'Go vet'
 & go.exe test -count=1 -tags 'desktop,production' -mod=readonly -timeout 300s ./...
 Confirm-NetScopeTool 'Local tests'
 $exe=Join-Path $targetDir 'NetScope.exe'
 & go.exe build -tags 'desktop,production' -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w -H=windowsgui' -o $exe .
 Confirm-NetScopeTool 'Go build'
 $check=Start-Process -FilePath $exe -WorkingDirectory $targetDir -ArgumentList '--verify-install' -WindowStyle Hidden -PassThru -Wait
 if($check.ExitCode -ne 0){throw 'Embedded assets or database could not be verified'}
 Copy-Item -LiteralPath 'packaging\windows\desktop-start.txt' -Destination (Join-Path $targetDir 'Getting started.txt')
 Copy-Item -LiteralPath 'THIRD_PARTY_NOTICES.txt' -Destination (Join-Path $targetDir 'Third-party notices.txt')
 Copy-Item -LiteralPath 'docs\DATA-SOURCES.md' -Destination (Join-Path $targetDir 'Data sources.txt')
 if($WixDirectory){
  Copy-Item -LiteralPath 'packaging\windows\netscope.ico' -Destination $targetDir
  Copy-Item -LiteralPath 'packaging\windows\desktop.wxs' -Destination $targetDir
  Push-Location -LiteralPath $targetDir
  try{
   & (Join-Path $WixDirectory 'candle.exe') -nologo -arch x64 -out desktop.wixobj desktop.wxs
   Confirm-NetScopeTool 'WiX candle'
   & (Join-Path $WixDirectory 'light.exe') -nologo -out NetScope-Setup-x64.msi desktop.wixobj
   Confirm-NetScopeTool 'WiX light'
  }finally{Pop-Location}
 }
 Get-ChildItem -LiteralPath $targetDir -File|Where-Object {$_.Extension -in @('.exe','.msi','.txt')}|Get-FileHash -Algorithm SHA256|Format-List
}finally{Pop-Location}
