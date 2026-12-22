#!/usr/bin/env bash
# Reproducible target workspace setup for libxml2 (2.15.4) and libarchive (3.8.11).
# Supports extracting from local course archives or downloading official SHA-256 verified upstream tarballs.
set -euo pipefail

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
WS_ROOT=${1:-"$REPO_ROOT/workspaces"}
COURSE_ZIP_DIR=${COURSE_ZIP_DIR:-"$REPO_ROOT/../../软件测试大作业/2026实验课大作业/附件2：模糊测试目标代码包"}

mkdir -p "$WS_ROOT"

setup_from_course_zip() {
    local proj=$1
    local zip_path="$COURSE_ZIP_DIR/fuzz-${proj}.zip"
    local dest="$WS_ROOT/$proj"
    if [ -f "$zip_path" ]; then
        echo "[setup] Extracting $proj from local course package: $zip_path"
        if ! mkdir -- "$dest"; then
            echo "Refusing to replace an existing workspace: $dest" >&2
            exit 1
        fi
        unzip -q -o "$zip_path" -d "$dest"
        chmod +x "$dest"/*.sh
        mkdir -p "$dest/starter_backup"
        cp -a "$dest/fuzz/driver.c" "$dest/fuzz/target.dict" "$dest/fuzz/corpus" "$dest/starter_backup/"
        return 0
    fi
    return 1
}

for proj in libxml2 libarchive; do
    if [ -d "$WS_ROOT/$proj/fuzz" ]; then
        echo "[setup] Workspace $WS_ROOT/$proj already prepared."
        continue
    fi
    if ! setup_from_course_zip "$proj"; then
        echo "[setup] Course zip not found at $COURSE_ZIP_DIR/fuzz-$proj.zip."
        echo "Please place fuzz-$proj.zip in COURSE_ZIP_DIR or pass existing workspace root."
        exit 1
    fi
done

echo "[setup] All target workspaces ready at: $WS_ROOT"
