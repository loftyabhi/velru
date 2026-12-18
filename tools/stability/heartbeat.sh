#!/bin/sh
# Opt-in lab sampler. stdout only, once per second for at most two hours.
set -eu
samples=${1-7200}
case "$samples" in
    ''|*[!0-9]*|?????*) exit 2 ;;
esac
[ "$samples" -ge 1 ] && [ "$samples" -le 7200 ] || exit 2
export LC_ALL=C
while [ "$samples" -gt 0 ]; do
    read -r uptime _ < /proc/uptime
    printf 'uptime_s=%s' "$uptime"
    for resource in cpu memory io; do
        path=/proc/pressure/$resource
        if [ -r "$path" ]; then
            while read -r kind avg10 _; do
                printf ' %s_%s_pct10=%s' "$resource" "$kind" "${avg10#avg10=}"
            done < "$path"
        fi
    done
    while read -r key value _; do
        case "$key" in
            MemAvailable:|Dirty:|Writeback:) printf ' %s_kib=%s' "${key%:}" "$value" ;;
        esac
    done < /proc/meminfo
    while read -r key value _; do
        case "$key" in
            procs_blocked|procs_running) printf ' %s=%s' "$key" "$value" ;;
        esac
    done < /proc/stat
    printf '\n'
    samples=$((samples - 1))
    if [ "$samples" -gt 0 ]; then sleep 1; fi
done
