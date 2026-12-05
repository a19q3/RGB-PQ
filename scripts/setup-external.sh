#!/usr/bin/env bash
# Fetch the vendored upstream repositories that rgb-pq depends on via path-deps.
#
# These are NOT committed (see .gitignore). Running this script makes a clean
# checkout self-contained and reproducible.
#
# Repos:
#   rgb-protocol/rgb-consensus  v0.11.1-rc.10  (Rust, lib rgbcore)
#   rgb-protocol/rgb-ops        v0.11.1-rc.10  (Rust, lib rgbstd)
#   rgb-protocol/rgb-schemas    v0.11.1-rc.10  (Rust, lib schemata)
#   btq-ag/btq-core             0.4.0          (C/C++ node, built separately)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT="$ROOT/external"
mkdir -p "$EXT"

checkout_pinned() {
    local url="$1" dir="$2" commit="$3"
    local path="$EXT/$dir"
    if [ ! -e "$path" ]; then
        git init --quiet "$path"
        git -C "$path" remote add origin "$url"
    elif [ "$(git -C "$path" rev-parse --show-toplevel 2>/dev/null)" != "$path" ]; then
        echo "[setup] $path must be a Git checkout" >&2
        return 1
    fi

    local changes
    changes="$(git -C "$path" status --porcelain --untracked-files=no)"
    if [ -n "$changes" ]; then
        echo "[setup] $path has local tracked changes; save them before setting up the pinned revision" >&2
        return 1
    fi
    if [ "$(git -C "$path" rev-parse --verify HEAD 2>/dev/null)" != "$commit" ]; then
        echo "[setup] fetching $dir at $commit"
        if ! git -C "$path" cat-file -e "$commit^{commit}" 2>/dev/null; then
            git -C "$path" fetch --depth 1 "$url" "$commit"
        fi
        git -C "$path" checkout --quiet --detach --no-overwrite-ignore "$commit"
    fi
    echo "[setup] $dir at $commit"
}

checkout_pinned https://github.com/rgb-protocol/rgb-consensus.git rgb-consensus 6dc95fa4c1a21dc3f1f9746932666cbd7793f765
checkout_pinned https://github.com/rgb-protocol/rgb-ops.git       rgb-ops       08911c5b66b8a7e628f6636a99a17b8082dbc232
checkout_pinned https://github.com/rgb-protocol/rgb-schemas.git   rgb-schemas   9fca57efc49e49e6e33a7ba3dad57dbccd91a41e
checkout_pinned https://github.com/btq-ag/btq-core.git            btq-core      8bba2513a03745c43713101cf4fa61f68dc94cd3

echo "[setup] done. External repos are in $EXT"
echo "[setup] To build the BTQ node, see scripts/build-btq.sh (optional; needed for live e2e)."
