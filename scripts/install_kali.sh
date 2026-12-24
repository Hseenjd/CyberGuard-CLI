#!/usr/bin/env bash
set -euo pipefail
if [[ ! -r /etc/os-release ]] || ! grep -qi '^ID=kali' /etc/os-release; then
 echo '[!] This installer is intended for Kali Linux only.' >&2
 exit 2
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v python3 >/dev/null || { echo '[!] Install python3 first.'; exit 1; }
python3 -m venv "$ROOT/.venv"
"$ROOT/.venv/bin/python" -m pip install --upgrade pip
"$ROOT/.venv/bin/pip" install "$ROOT"
echo '[+] CyberGuard installed.'
echo "[+] Run: $ROOT/.venv/bin/cyberguard doctor"
echo "[+] Help: $ROOT/.venv/bin/cyberguard --help"
