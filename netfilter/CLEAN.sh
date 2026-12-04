#!/bin/sh
set -eu
cd -- "$(dirname -- "$(realpath -- "$0")")"

for file in ./Module.symvers ./modules.order ./*.ko ./*.o ./*.mod ./*.mod.c ./.*.cmd; do
    if [ -f "$file" ] || [ -L "$file" ]; then
        rm -f -- "$file"
    fi
done
