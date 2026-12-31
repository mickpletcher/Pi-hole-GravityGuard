#!/bin/sh
# Only use a private directory of offline copies, never a Pi-hole data directory.
set -eu
if [ "$#" -ne 2 ] || [ "$(id -u)" = 0 ]; then
    echo "Run as a non-root user: sh tools/isolated_build.sh INPUT_DIR NEW_OUTPUT_DIR" >&2
    exit 2
fi
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)
input=$(CDPATH='' cd "$1" && pwd -P)
case "$input/" in /etc/pihole/*) exit 2;; esac
for file in "$input/snapshot.db" "$input/feeds"; do
    [ ! -L "$file" ] || exit 2
done
[ -f "$input/snapshot.db" ] && [ -d "$input/feeds" ] || exit 2
umask 077
mkdir -- "$2"
out=$(CDPATH='' cd "$2" && pwd -P)
case "$root$input$out" in *','*|*'"'*) echo "Unsupported mount path" >&2; exit 2;; esac
exec docker run --rm --pull=never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m --workdir /app \
    --mount "type=bind,source=$root/gravityguard,target=/app/gravityguard,readonly" \
    --mount "type=bind,source=$input,target=/input,readonly" \
    --mount "type=bind,source=$out,target=/out" \
    python:3.12-slim python -B -m gravityguard.build_candidate --pihole-core 6.7 \
    --current /input/snapshot.db --source-dir /input/feeds --output /out/candidate.db
