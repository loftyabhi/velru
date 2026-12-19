# Sourced only by the disposable graphical VM proof and its regression tests.
# Exit 75 is HelperBusy, a pre-dispatch refusal. Never replay a timeout,
# transport error, policy failure or a real power request.
p10_check() (
    output=$1
    shift
    if [ "$1" = reboot ] && { [ "$#" != 4 ] || [ "$3" != --confirm ] || [ "$4" != --dry-run ]; }; then
        echo "P10 requires a dry-run reboot" >&2
        exit 4
    fi
    for delay in 0 0.25 0.5 1 2 3; do
        if [ "$delay" != 0 ]; then
            echo "P10 helper busy before $1, retrying in ${delay}s" >&2
            sleep "$delay" || exit 1
        fi
        # Pass argv directly, including the guest-generated plan ID. Truncate
        # on each attempt so only the successful response reaches assertions.
        if runuser -u user -- velru --helper-socket /run/velru/helper.sock "$@" --json >"$output"; then
            exit 0
        else
            rc=$?
        fi
        [ "$rc" = 75 ] || break
    done
    echo "P10 helper command failed: $* (exit $rc)" >&2
    exit "$rc"
)
