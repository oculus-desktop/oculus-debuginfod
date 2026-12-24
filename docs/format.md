# Published debug symbols

One OCI artifact per ELF build-id, tagged with the build-id (lowercase hex), in:

- `ghcr.io/oculus-desktop/debuginfo/rpm`: the Oculus RPMs, pushed by `oculus-desktop/packages`
- `ghcr.io/oculus-desktop/debuginfo/flatpak`: the Oculus Flatpak apps, pushed by `oculus-desktop/flatpak-remote`

`artifactType` is `application/vnd.oculus.debuginfo.v1`. Layers:

| Media type | Contents |
| --- | --- |
| `application/vnd.oculus.debuginfo.elf.v1+zstd` | the split debug file (or the dwz alternate file) |
| `application/vnd.oculus.debuginfo.executable.v1+zstd` | the stripped binary as shipped; absent for dwz files |
| `application/vnd.oculus.debuginfo.sources.v1.tar+zstd` | the sources; members are absolute paths without the leading `/` |
| `application/vnd.oculus.debuginfo.signature.v1+pgp` | an OpenPGP signed message holding the statement below |

The statement:

```json
{"type": "oculus-debuginfo", "build_id": "<hex>",
 "layers": [{"role": "debuginfo", "digest": "sha256:<hex>", "size": 123}]}
```

A reader accepts an artifact only when the signature verifies against a trusted key, `build_id` is the one asked for,
and every blob it serves matches the digest in the statement. The manifest itself is not trusted.
