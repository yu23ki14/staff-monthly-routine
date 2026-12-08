#!/usr/bin/env bash
# プラグインを .plugin ファイル（zip）にまとめる。GitHub に慣れていない団体に手渡しする用。
# 使い方: tools/build-plugin.sh  → dist/staff-monthly-routine-<version>.plugin
set -euo pipefail
cd "$(dirname "$0")/.."
PLUGIN_DIR=plugins/staff-monthly-routine
VERSION=$(python3 -c "import json;print(json.load(open('$PLUGIN_DIR/.claude-plugin/plugin.json'))['version'])")
OUT="$PWD/dist/staff-monthly-routine-$VERSION.plugin"
mkdir -p dist && rm -f "$OUT"
(cd "$PLUGIN_DIR" && zip -qr "$OUT" . -x '*/__pycache__/*' '*.pyc' '.DS_Store')
echo "$OUT"
