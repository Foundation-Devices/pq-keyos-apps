#!/bin/zsh
set -eu
cd "${0:A:h}"
ref=d8b78453361927175ce9c3c4465bd9294659f26a
core=${SHRINCSNET_CORE:-"$PWD/target/shrincsnet/core"}
if [[ ! -d "$core/.git" ]]; then
    mkdir -p "$core"
    git init --quiet "$core"
    git -C "$core" remote add origin https://github.com/shrincsnet/bitcoin-dev.git
fi
if ! git -C "$core" rev-parse --verify HEAD >/dev/null 2>&1; then
    git -C "$core" sparse-checkout set test/functional/test_framework
    git -C "$core" fetch --quiet --filter=blob:none --depth=1 origin "$ref"
    git -C "$core" checkout --quiet --detach FETCH_HEAD
fi
if [[ "$(git -C "$core" rev-parse HEAD)" != "$ref" ]]; then
    print -u2 "The SHRINCSnet reference checkout must be at $ref."
    exit 1
fi
if [[ ! -x target/companion/venv/bin/python ]]; then
    mkdir -p target/companion
    python3.11 -m venv target/companion/venv
    target/companion/venv/bin/python -m pip install 'Pillow==13.0.0'
fi
export PYTHONPATH="$core/test/functional"
exec target/companion/venv/bin/python shrincsnet_live.py "$@"
