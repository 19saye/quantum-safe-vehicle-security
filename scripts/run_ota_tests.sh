#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT HUP INT TERM

mkdir -p "$test_root/demo/ota_update/state"
cd "$test_root"
"$repo_root/demo/ota_update/ota_protocol_tests" "$@"
