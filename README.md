# oculus-debuginfod

Debug symbols for what Oculus builds, served to `gdb`, `flatpak-coredumpctl`, `eu-stack`, `perf` and any other
debuginfod client.

The symbols are published by CI to the GitHub container registry, one signed artifact per build-id
([docs/format.md](docs/format.md)). `oculus-debuginfod` runs on the computer that debugs, listens on
`127.0.0.1:8049`, fetches what a client asks for, checks its signature and serves it. Fedora's own binaries come from
Fedora's debuginfod as before.

- `src/`: the daemon (Vala), started by `oculus-debuginfod.socket`
- `publish/publish-debuginfo.py`: what CI runs to publish
- `keys/`: the public keys it trusts
- `tests/run.sh`: end-to-end tests in a container against a throwaway registry (needs podman)

## Using it

Nothing to set up: `/etc/debuginfod/oculus.urls` adds it to `DEBUGINFOD_URLS` at login.

    coredumpctl debug <pid>          # where gdb is installed
    debuginfod-find debuginfo <build-id>
