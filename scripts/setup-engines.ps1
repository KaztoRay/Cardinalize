# Fetch the upstream engines Cardinalize integrates into .\engines  (Windows / PowerShell)
# Requires: git. Building/running them additionally needs Docker, Go, and Bun/Node.
#
# Licenses (retained with each clone): strix=Apache-2.0, PentestGPT=MIT,
# pentagi=MIT, ARTEX=AGPL-3.0(+restrictions), CyberStrike=AGPL-3.0-only.
$ErrorActionPreference = "Stop"

$EnginesDir = if ($env:CARDINALIZE_ENGINES_DIR) { $env:CARDINALIZE_ENGINES_DIR } else { "engines" }
New-Item -ItemType Directory -Force -Path $EnginesDir | Out-Null

function Clone-Engine([string]$Name, [string]$Url) {
    $dest = Join-Path $EnginesDir $Name
    if (Test-Path (Join-Path $dest ".git")) {
        Write-Host "==> $Name already present, pulling"
        git -C $dest pull --ff-only
    } else {
        Write-Host "==> cloning $Name"
        git clone --depth 1 $Url $dest
    }
}

Clone-Engine "strix"       "https://github.com/usestrix/strix.git"
Clone-Engine "PentestGPT"  "https://github.com/GreyDGL/PentestGPT.git"
Clone-Engine "pentagi"     "https://github.com/vxcontrol/pentagi.git"
Clone-Engine "artex"       "https://github.com/KaztoRay/artex-ko-plus.git"
Clone-Engine "CyberStrike" "https://github.com/CyberStrikeus/CyberStrike.git"

Write-Host ""
Write-Host "Done. Engines in .\$EnginesDir"
Write-Host "Next: build each per its own README, then wire cardinalize\engines\*_adapter.py."
