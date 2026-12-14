#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
exec ./netscope --observe --open
