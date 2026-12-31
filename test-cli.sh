#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Linux CLI regression tests. No LAN interface or display is required.
set -euo pipefail
cli=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
printf abc > sample
digest=$(sha256sum sample | cut -d ' ' -f 1)
[[ $(timeout 5 "$cli" --verify sample "$digest" 2>log) == "$digest" ]]
grep -Fq 'SHA-256 matches' log
expect_error() {
  local code=$1 phrase=$2 status=0
  shift 2
  timeout 5 "$cli" "$@" </dev/null >out 2>log || status=$?
  [[ $status == "$code" ]] && grep -Fq -- "$phrase" log || {
    cat log >&2
    exit 1
  }
}
expect_error 1 'SHA-256 mismatch' --verify sample "$(printf '%064d' 0)"
expect_error 2 '--verify' --verify
expect_error 2 '--receive' --receive
expect_error 2 '--receive' --receive --destination folder
expect_error 2 '--destination' --receive 192.168.1.1 --destination
expect_error 2 '--bind' --send sample --bind
expect_error 2 '--limit' --send sample --limit
expect_error 2 '--limit' --send sample --limit --compress
expect_error 2 '--expire' --send sample --expire
expect_error 2 "Invalid option" --send sample --accept
"$cli" --help | grep -Fq -- "--accept"
echo "CLI verification and missing arguments passed"
