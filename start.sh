#!/bin/bash
set -euo pipefail

script=${BASH_SOURCE[0]}
[[ "$script" = /* ]] || script="$PWD/$script"
exec python3 -I "${script%/*}/tools/project_lifecycle.py" start "$@"
