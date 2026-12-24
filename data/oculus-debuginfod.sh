# Oculus publishes its debug symbols as whole files that are checked before they are served, so the first
# request for a large one takes longer than the debuginfod client's default patience of 90 seconds.
if [ -z "${DEBUGINFOD_TIMEOUT:-}" ]; then
    export DEBUGINFOD_TIMEOUT=600
fi
