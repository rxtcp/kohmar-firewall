#!/bin/bash
set -euo pipefail

script=${BASH_SOURCE[0]}
[[ "$script" = /* ]] || script="$PWD/$script"
launcher=lab_session
if [[ ${1:-} == device ]]; then
    shift
    launcher=project_lifecycle
elif (( EUID == 0 )) && [[ ${1:-} != lab && ${1:-} != web ]]; then
    # Keep the original sudo invocation for a standalone device.
    launcher=project_lifecycle
fi
exec python3 -I "${script%/*}/tools/$launcher.py" start "$@"
