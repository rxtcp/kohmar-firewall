#!/bin/sh
set -eu
ROOTDIR=$(CDPATH='' cd -- "$(dirname -- "$0")/../erlang" && pwd)
set -- "$ROOTDIR"/erts-*/bin/erlexec "$@"
exec_path=$1
shift
BINDIR=$(dirname -- "$exec_path")
EMU=beam
PROGNAME=erl
export ROOTDIR BINDIR EMU PROGNAME
exec "$exec_path" "$@"
