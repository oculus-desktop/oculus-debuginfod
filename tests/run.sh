#!/bin/sh
# Build and run the tests in a container, against a throwaway registry. Needs podman.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
port=${REGISTRY_PORT:-5097}
image=localhost/oculus-debuginfod-test
podman build -q -t $image -f "$here/tests/Containerfile" "$here/tests" >/dev/null
registry=$(podman run -d --rm -p "127.0.0.1:$port:5000" docker.io/library/registry:2)
trap 'podman stop -t 0 "$registry" >/dev/null' EXIT
podman run --rm --network=host --security-opt label=disable --cap-add=SYS_PTRACE -v "$here":/src:ro \
    -e DEBUGINFOD_TEST_REGISTRY="127.0.0.1:$port" $image sh -ec '
    meson setup /tmp/build /src >/dev/null
    meson compile -C /tmp/build
    meson test -C /tmp/build --print-errorlogs'
