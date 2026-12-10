# Capture dashboard screenshots with headless Microsoft Edge.
# Usage: start the app (python app.py), then: powershell -File scripts/screenshots.ps1
param([string]$Base = "http://127.0.0.1:5000", [string]$Out = "docs/screenshots")

$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
          "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw "Microsoft Edge not found" }
New-Item -ItemType Directory -Force $Out | Out-Null
$outAbs = (Resolve-Path $Out).Path

$runs = Invoke-RestMethod "$Base/api/runs"
$multi = ($runs | Where-Object scenario_key -eq "multiple_anomalies" | Select-Object -First 1).id
$mixed = ($runs | Where-Object scenario_key -eq "mixed_evaluation" | Select-Object -First 1).id

$shots = @(
  @{ name = "01_overview_mixed.png";        url = "/analysis?run=$mixed&theme=light#overview"; h = 1560 },
  @{ name = "02_overview_multi_dark.png";   url = "/analysis?run=$multi&theme=dark#overview"; h = 1560 },
  @{ name = "03_alerts.png";                url = "/analysis?run=$mixed#alerts";        h = 1100 },
  @{ name = "04_stations.png";              url = "/analysis?run=$mixed#stations";      h = 1100 },
  @{ name = "05_observations.png";          url = "/analysis?run=$multi#observations";  h = 1100 },
  @{ name = "06_evaluation.png";            url = "/analysis?theme=light#evaluation";   h = 1500 },
  @{ name = "07_configuration.png";         url = "/analysis#config";                   h = 1000 },
  @{ name = "08_history.png";               url = "/analysis#history";                  h = 800 }
)
foreach ($s in $shots) {
  $file = Join-Path $outAbs $s.name
  $profile = Join-Path $env:TEMP ("rbs-edge-" + [guid]::NewGuid())
  $argList = @("--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--force-device-scale-factor=1",
               "--user-data-dir=`"$profile`"", "--window-size=1440,$($s.h)", "--virtual-time-budget=8000",
               "--screenshot=`"$file`"", "`"$Base$($s.url)`"")
  Start-Process -FilePath $edge -ArgumentList $argList -Wait -WindowStyle Hidden
  Remove-Item -Recurse -Force $profile -ErrorAction SilentlyContinue
  Write-Output ("{0,-30} {1,8} bytes" -f $s.name, (Get-Item $file).Length)
}
