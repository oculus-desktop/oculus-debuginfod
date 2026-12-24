# Keys oculus-debuginfod trusts

Binary OpenPGP public keys (gpgv reads nothing else). Both keys exist already; nothing is made for this.

- `oculus-packages.gpg`: signs the RPM symbols. Same key as `packages/signing/RPM-GPG-KEY-oculus-desktop` (ADR 0034).
- `oculus-apps.gpg`: signs the Flatpak app symbols. Same key as `flatpak-remote/signing/oculus.gpg`.
