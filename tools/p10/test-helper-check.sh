#!/bin/sh
set -eu
. "$(dirname "$0")/helper-check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sleep() { echo "$1" >>"$tmp/delays"; }
runuser() {
    [ "$1 $2 $3 $4 $5 $6" = "-u user -- velru --helper-socket /run/velru/helper.sock" ] || return 99
    shift 6
    [ "$1" = reboot ] && [ "$2" = "test plan" ] && [ "$5" = --json ] || return 98
    echo attempt >>"$tmp/calls"
    if [ "$(wc -l <"$tmp/calls")" -le "$failures" ]; then
        echo 'unsuccessful attempt'
        return "$code"
    fi
    echo '{"state":"ready"}'
}
check() {
    code=$1 failures=$2 expected=$3 attempts=$4
    : >"$tmp/calls"
    : >"$tmp/delays"
    rc=0
    p10_check "$tmp/result" reboot 'test plan' --confirm --dry-run 2>"$tmp/log" || rc=$?
    test "$rc" = "$expected"
    test "$(wc -l <"$tmp/calls")" = "$attempts"
    test "$(wc -l <"$tmp/delays")" = "$((attempts - 1))"
    if [ "$rc" = 0 ]; then
        test "$(cat "$tmp/result")" = '{"state":"ready"}'
    else
        grep -q "exit $rc" "$tmp/log"
    fi
}
check 75 0 0 1
check 75 2 0 3
check 75 6 75 6
for error in 1 4 5 6 7 124; do check "$error" 1 "$error" 1; done
rc=0
p10_check "$tmp/result" reboot 'test plan' --confirm 2>"$tmp/log" || rc=$?
test "$rc" = 4
test "$(wc -l <"$tmp/calls")" = 1
echo "P10 helper retry checks passed"
