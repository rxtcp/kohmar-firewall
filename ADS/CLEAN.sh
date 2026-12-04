#!/bin/sh
set -eu
cd -- "$(dirname -- "$(realpath -- "$0")")"

for file in ./*.o ./moc_* ./ADS; do
    if [ -f "$file" ] || [ -L "$file" ]; then
        rm -f -- "$file"
    fi
done
