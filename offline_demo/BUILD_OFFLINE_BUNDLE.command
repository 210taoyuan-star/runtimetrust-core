#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "===================================================="
echo "RUNTIMETRUST Offline Demo — Bundle Builder"
echo "===================================================="
echo "This step runs on a CONNECTED staging machine."
echo "It downloads wheels once and packages them for offline transfer."
echo

python3 offline_demo/build_offline_bundle.py

echo
echo "Bundle created under offline_demo/dist/"
echo "Transfer the ZIP to the offline machine, then run INSTALL_OFFLINE.command."
