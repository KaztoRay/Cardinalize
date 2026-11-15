#!/usr/bin/env bash
# Fetch the upstream engines Cardinalize integrates into ./engines.
# Requires: git. Building/running them additionally needs Docker, Go, and Bun/Node.
#
# Licenses (retained with each clone): strix=Apache-2.0, PentestGPT=MIT,
# pentagi=MIT, ARTEX=AGPL-3.0(+restrictions), CyberStrike=AGPL-3.0-only.
set -euo pipefail

ENGINES_DIR="${CARDINALIZE_ENGINES_DIR:-engines}"
mkdir -p "$ENGINES_DIR"

clone() {  # name url
  local dest="$ENGINES_DIR/$1"
  if [ -d "$dest/.git" ]; then
    echo "==> $1 already present, pulling"
    git -C "$dest" pull --ff-only || true
  else
    echo "==> cloning $1"
    git clone --depth 1 "$2" "$dest"
  fi
}

clone strix        https://github.com/usestrix/strix.git
clone PentestGPT   https://github.com/GreyDGL/PentestGPT.git
clone pentagi      https://github.com/vxcontrol/pentagi.git
clone artex        https://github.com/KaztoRay/artex-ko-plus.git
clone CyberStrike  https://github.com/CyberStrikeus/CyberStrike.git

echo
echo "Done. Engines in ./$ENGINES_DIR"
echo "Next: build each per its own README (Docker for strix/pentagi/artex, Bun for CyberStrike),"
echo "then wire the adapters in cardinalize/engines/*_adapter.py."
