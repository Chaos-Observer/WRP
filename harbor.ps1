param(
  [ValidateSet('status','start','stop','move')][string]$Action='status',
  [ValidateSet('c','d')][string]$Source='c',
  [int]$Epoch=1
)
$ErrorActionPreference = 'Stop'
$wrpRoot = Join-Path $env:USERPROFILE '.wrp-harbor'
$wrpPython = Join-Path $PSScriptRoot '.venv-wrp\Scripts\python.exe'
if (!(Test-Path -LiteralPath $wrpPython)) { $wrpPython = (Get-Command python).Source }
$wrpDeps = Join-Path $env:USERPROFILE '.codex\tmp\wrp-lab-packages'
$wrpOldPath = $env:PYTHONPATH
Push-Location $PSScriptRoot
try {
  if (Test-Path -LiteralPath $wrpDeps) { $env:PYTHONPATH = "$wrpDeps;$wrpOldPath" }
  if ($Action -eq 'start' -and !(Test-Path -LiteralPath $wrpRoot)) {
    & $wrpPython -B -m wrp_lab.harbor init
    if ($LASTEXITCODE) { throw 'Initialization failed' }
  }
  if ($Action -eq 'move') {
    & $wrpPython -B -m wrp_lab.harbor move --source $Source --epoch $Epoch
    if ($LASTEXITCODE) { throw 'Handoff failed' }
    return
  }
  $wrpCfg = Get-Content -Raw -LiteralPath (Join-Path $wrpRoot 'config.json') | ConvertFrom-Json
  foreach ($wrpRole in @('c','d','a','b')) {
    $wrpPort = $wrpCfg.ports.$wrpRole
    $wrpListen = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $wrpPort -State Listen -ErrorAction SilentlyContinue
    if ($wrpListen) {
      $wrpPid = $wrpListen.OwningProcess
      $wrpProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$wrpPid"
      if ($wrpProcess.CommandLine -notmatch "\s-m\s+wrp_lab\.harbor\s+$wrpRole\s*$") { throw "Port $wrpPort belongs to another application" }
      if ($Action -eq 'stop') {
        Stop-Process -Id $wrpPid
        Write-Output "Stopped $wrpRole"
      } else { Write-Output "$wrpRole listening on $wrpPort" }
    } elseif ($Action -eq 'start') {
      $wrpChild = Start-Process -FilePath $wrpPython -ArgumentList @('-B','-m','wrp_lab.harbor',$wrpRole) -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $wrpRoot "$wrpRole.err")
      Write-Output "Starting $wrpRole on $wrpPort (PID $($wrpChild.Id))"
    } else { Write-Output "$wrpRole offline" }
  }
  & $wrpPython -B -m wrp_lab.harbor status
} finally {
  Pop-Location
  $env:PYTHONPATH = $wrpOldPath
}
