#!/bin/zsh
set -eu
cd "${0:A:h}"
if [[ ! -x target/companion/venv/bin/python ]]; then
    python3.11 -m venv target/companion/venv
    target/companion/venv/bin/python -m pip install 'Pillow==13.0.0'
fi
exec target/companion/venv/bin/python companion.py "$@"
