#!/bin/bash
# NeuroArtex MCP Auto-Setup Script
# Detects installed pentest tools and registers their MCP configs.
# Run after first install: ./scripts/setup-mcps.sh
#
# This script reads mcp/configs/index.json and checks if each tool's
# required_binary is in PATH. For tools that are found, it prints the
# MCP config JSON that can be imported via the ARTEX API or UI.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
INDEX="$ROOT_DIR/mcp/configs/index.json"

if [ ! -f "$INDEX" ]; then
    echo "Error: MCP config index not found at $INDEX"
    exit 1
fi

echo "=== NeuroArtex MCP Auto-Setup ==="
echo ""

FOUND=0
MISSING=0
OPTIONAL=0

# Parse index.json and check each tool
python3 -c "
import json, shutil, sys

with open('$INDEX') as f:
    idx = json.load(f)

found = []
missing = []
optional = []

for cfg in idx['configs']:
    name = cfg['name']
    binary = cfg.get('required_binary')
    if binary is None:
        optional.append(name)
        continue
    if shutil.which(binary):
        found.append((name, binary, cfg['file']))
    else:
        missing.append((name, binary))

print('DETECTED TOOLS:')
for name, binary, f in found:
    print(f'  [OK] {name} ({binary}) -> {f}')
print()

if optional:
    print('OPTIONAL (no binary check needed):')
    for name in optional:
        print(f'  [--] {name} (configure URL/API key in UI)')
    print()

if missing:
    print('NOT FOUND:')
    for name, binary in missing:
        print(f'  [  ] {name} (needs: {binary})')
    print()

print(f'Summary: {len(found)} detected, {len(optional)} optional, {len(missing)} not installed')
print()

if found:
    print('To register detected tools, import their configs via:')
    print('  ARTEX UI -> System -> MCP Servers -> Add')
    print()
    print('Or via API:')
    for name, binary, f in found:
        print(f'  curl -X POST http://localhost:1337/api/mcp -H \"Content-Type: application/json\" -d @mcp/configs/{f}')
"

echo ""
echo "=== Setup Complete ==="
