#!/usr/bin/env python3
"""Publish debug symbols to an OCI registry, one signed artifact per ELF build-id. See docs/format.md.

usage: publish-debuginfo.py --repo <registry/name> [options] rpms <dir>...
       publish-debuginfo.py --repo <registry/name> [options] trees --binaries <dir> --debug <dir> [--sources <dir>=<path>]...

rpms   takes directories of binary, debuginfo and debugsource RPMs (needs rpm, rpm2cpio and cpio).
trees  takes unpacked files: the shipped (stripped) binaries, their split .debug files and the sources, each source
       directory with the absolute path the debuginfo names it by.

SIGNING_KEY holds the armored secret key, SIGNING_PASSPHRASE its passphrase if it has one. GHCR_USER and GHCR_TOKEN
log in to the registry. A build-id that already has a tag is left alone. Needs skopeo, gpg and zstd.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ARTIFACT = "application/vnd.oculus.debuginfo.v1"
EMPTY = "application/vnd.oci.empty.v1+json"
MEDIA = {
    "debuginfo": "application/vnd.oculus.debuginfo.elf.v1+zstd",
    "executable": "application/vnd.oculus.debuginfo.executable.v1+zstd",
    "sources": "application/vnd.oculus.debuginfo.sources.v1.tar+zstd",
    "signature": "application/vnd.oculus.debuginfo.signature.v1+pgp",
}
STATEMENT_TYPE = "oculus-debuginfo"
# GHCR's limit for one layer
MAX_LAYER = 10 * 1000 ** 3
NT_GNU_BUILD_ID = 3


def _note_build_id(data, endian):
    offset = 0
    while offset + 12 <= len(data):
        namesz, descsz, kind = struct.unpack_from(endian + "III", data, offset)
        name_at = offset + 12
        desc_at = name_at + ((namesz + 3) & ~3)
        if kind == NT_GNU_BUILD_ID and data[name_at:name_at + namesz] == b"GNU\0":
            return data[desc_at:desc_at + descsz].hex()
        offset = desc_at + ((descsz + 3) & ~3)
    return None


def build_id(path):
    """The GNU build-id of an ELF file, or None for anything else."""
    try:
        with open(path, "rb") as f:
            ident = f.read(64)
            if len(ident) < 52 or ident[:4] != b"\x7fELF":
                return None
            wide, endian = ident[4] == 2, "<" if ident[5] == 1 else ">"
            if wide:
                phoff, shoff = struct.unpack_from(endian + "QQ", ident, 32)
                phentsize, phnum, shentsize, shnum = struct.unpack_from(endian + "HHHH", ident, 54)
            else:
                phoff, shoff = struct.unpack_from(endian + "II", ident, 28)
                phentsize, phnum, shentsize, shnum = struct.unpack_from(endian + "HHHH", ident, 42)

            def notes(table, size, count, kind, fields):
                for i in range(count):
                    f.seek(table + i * size)
                    entry = f.read(size)
                    if len(entry) < size or struct.unpack_from(endian + "I", entry, fields[0])[0] != kind:
                        continue
                    offset, length = (struct.unpack_from(endian + ("Q" if wide else "I"), entry, at)[0]
                                      for at in fields[1:])
                    if length > 1 << 20:
                        continue
                    f.seek(offset)
                    found = _note_build_id(f.read(length), endian)
                    if found:
                        return found
                return None

            # SHT_NOTE sections first: a split .debug file keeps them, its program headers point nowhere useful
            return (notes(shoff, shentsize, shnum, 7, (4, 24, 32) if wide else (4, 16, 20))
                    or notes(phoff, phentsize, phnum, 4, (0, 8, 32) if wide else (0, 4, 16)))
    except (OSError, struct.error):
        return None


def regular_files(root):
    for directory, _, names in os.walk(root):
        for name in sorted(names):
            path = os.path.join(directory, name)
            if os.path.isfile(path) and not os.path.islink(path):
                yield path


def collect(debug_dirs, binary_dirs):
    """{build-id: (debug file, executable or None)}"""
    debug = {}
    for root in debug_dirs:
        for path in regular_files(root):
            found = build_id(path)
            if found:
                debug.setdefault(found, path)
    executables = {}
    for root in binary_dirs:
        for path in regular_files(root):
            if path.endswith(".debug"):
                continue
            found = build_id(path)
            if found in debug and path != debug[found]:
                executables.setdefault(found, path)
    return {found: (path, executables.get(found)) for found, path in sorted(debug.items())}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def compress(source, target):
    subprocess.run(["zstd", "-q", "-f", "-T0", "-10", "-o", str(target), "--", str(source)], check=True)


def sources_tar(sources, target):
    """sources: [(directory, absolute path it stands for)]. The same files give the same bytes, so the registry
    stores one copy however often it is published. Returns False when there are no files."""
    members = {}
    for directory, prefix in sources:
        for path in regular_files(directory):
            name = os.path.normpath(os.path.join(prefix, os.path.relpath(path, directory))).lstrip("/")
            members.setdefault(name, path)
    if not members:
        return False

    def plain(info):
        info.mtime, info.uid, info.gid, info.uname, info.gname, info.mode = 0, 0, 0, "", "", 0o644
        return info

    with tarfile.open(target, "w", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(members):
            tar.add(members[name], arcname=name, recursive=False, filter=plain)
    return True


class Signer:
    def __init__(self, key, passphrase=""):
        self.home = tempfile.TemporaryDirectory()
        self.passphrase = passphrase
        self.gpg(["--import"], key.encode())

    def gpg(self, args, data):
        command = ["gpg", "--homedir", self.home.name, "--batch", "--no-tty", "--quiet"]
        read_end = None
        if self.passphrase:
            read_end, write_end = os.pipe()
            os.write(write_end, self.passphrase.encode())
            os.close(write_end)
            command += ["--pinentry-mode", "loopback", "--passphrase-fd", str(read_end)]
        try:
            return subprocess.run(command + args, input=data, check=True, capture_output=True,
                                  pass_fds=(read_end,) if read_end is not None else ()).stdout
        except subprocess.CalledProcessError as e:
            raise SystemExit("gpg failed: " + e.stderr.decode(errors="replace").strip())
        finally:
            if read_end is not None:
                os.close(read_end)

    def sign(self, data):
        return self.gpg(["--sign", "--output", "-"], data)

    def close(self):
        subprocess.run(["gpgconf", "--homedir", self.home.name, "--kill", "all"], capture_output=True)
        self.home.cleanup()


class Registry:
    def __init__(self, repo, insecure=False, attempts=4):
        self.repo, self.insecure, self.attempts = repo, insecure, attempts
        self._tags = None

    def _options(self, prefix):
        options = []
        if self.insecure:
            options.append(f"--{prefix}tls-verify=false")
        user, token = os.environ.get("GHCR_USER"), os.environ.get("GHCR_TOKEN")
        if user and token:
            options.append(f"--{prefix}creds={user}:{token}")
        return options

    def tags(self):
        if self._tags is None:
            listed = subprocess.run(["skopeo", "list-tags", *self._options(""), f"docker://{self.repo}"],
                                    capture_output=True, text=True)
            if listed.returncode == 0:
                self._tags = set(json.loads(listed.stdout)["Tags"])
            elif any(m in listed.stderr for m in ("name unknown", "repository name not known", "NAME_UNKNOWN")):
                self._tags = set()  # nothing was ever published here
            else:
                # Uploading again is harmless, so a failed listing only costs time
                print(f"warning: can't list tags: {listed.stderr.strip()}", file=sys.stderr)
                self._tags = set()
        return self._tags

    def push(self, layout, tag):
        command = ["skopeo", "copy", "--preserve-digests", *self._options("dest-"), f"oci:{layout}",
                   f"docker://{self.repo}:{tag}"]
        for attempt in range(1, self.attempts + 1):
            done = subprocess.run(command, capture_output=True, text=True)
            if done.returncode == 0:
                self.tags().add(tag)
                return
            print(f"push of {tag} failed (attempt {attempt}): {done.stderr.strip()}", file=sys.stderr)
            if attempt < self.attempts:
                time.sleep(10 * attempt)
        raise SystemExit(f"could not push {tag} to {self.repo}")


class Layout:
    """An OCI layout holding one artifact."""

    def __init__(self, directory):
        self.directory = pathlib.Path(directory)
        self.blobs = self.directory / "blobs" / "sha256"
        self.blobs.mkdir(parents=True)

    def add_bytes(self, data, media_type):
        digest = hashlib.sha256(data).hexdigest()
        (self.blobs / digest).write_bytes(data)
        return {"mediaType": media_type, "digest": f"sha256:{digest}", "size": len(data)}

    def add_file(self, path, media_type):
        size = os.path.getsize(path)
        if size > MAX_LAYER:
            raise SystemExit(f"{path}: {size} bytes is over the registry's limit of {MAX_LAYER} for a layer")
        digest = sha256_file(path)
        target = self.blobs / digest
        if not target.exists():
            try:
                os.link(path, target)
            except OSError:
                shutil.copyfile(path, target)
        return {"mediaType": media_type, "digest": f"sha256:{digest}", "size": size}

    def finish(self, layers):
        manifest = {"schemaVersion": 2, "mediaType": MANIFEST, "artifactType": ARTIFACT,
                    "config": self.add_bytes(b"{}", EMPTY), "layers": layers}
        entry = self.add_bytes(json.dumps(manifest, sort_keys=True).encode(), MANIFEST)
        (self.directory / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
        (self.directory / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [entry]}))


def statement(found, layers):
    roles = {media: role for role, media in MEDIA.items()}
    return json.dumps({"type": STATEMENT_TYPE, "build_id": found,
                       "layers": [{"role": roles[x["mediaType"]], "digest": x["digest"], "size": x["size"]}
                                  for x in layers]}, sort_keys=True).encode()


def publish(found_files, sources, registry, signer, scratch):
    """Publishes what collect() found. sources: as for sources_tar. Returns (published, already there)."""
    scratch = pathlib.Path(scratch)
    missing = {found: files for found, files in found_files.items() if found not in registry.tags()}
    if not missing:
        return 0, len(found_files)
    packed_sources = None
    tar = scratch / "sources.tar"
    if sources_tar(sources, tar):
        packed_sources = scratch / "sources.tar.zst"
        compress(tar, packed_sources)
        tar.unlink()
    for found, (debug, executable) in missing.items():
        work = scratch / found
        layout = Layout(work / "oci")
        layers = []
        for role, path in (("debuginfo", debug), ("executable", executable)):
            if path:
                compress(path, work / f"{role}.zst")
                layers.append(layout.add_file(work / f"{role}.zst", MEDIA[role]))
        if packed_sources:
            layers.append(layout.add_file(packed_sources, MEDIA["sources"]))
        layers.append(layout.add_bytes(signer.sign(statement(found, layers)), MEDIA["signature"]))
        layout.finish(layers)
        registry.push(work / "oci", found)
        shutil.rmtree(work)
        print(f"published {found}  {os.path.basename(debug)}", flush=True)
    if packed_sources:
        packed_sources.unlink()
    return len(missing), len(found_files) - len(missing)


def extract_rpm(rpm, target):
    target.mkdir(parents=True, exist_ok=True)
    unpack = subprocess.Popen(["rpm2cpio", str(rpm)], stdout=subprocess.PIPE)
    subprocess.run(["cpio", "--quiet", "-idm", "--no-absolute-filenames"], stdin=unpack.stdout, cwd=target,
                   check=True)
    if unpack.wait():
        raise SystemExit(f"cannot unpack {rpm}")


def rpm_groups(directories):
    """{source RPM: [RPM paths]}, only for source packages that have a debuginfo package here."""
    groups = {}
    for directory in directories:
        for rpm in sorted(pathlib.Path(directory).rglob("*.rpm")):
            if rpm.name.endswith(".src.rpm"):
                continue
            name, source = subprocess.run(
                ["rpm", "-qp", "--nosignature", "--qf", "%{NAME}\n%{SOURCERPM}", str(rpm)],
                check=True, capture_output=True, text=True).stdout.split("\n")
            groups.setdefault(source, []).append((name, rpm))
    return {source: [rpm for _, rpm in rpms] for source, rpms in groups.items()
            if any("-debuginfo" in name for name, _ in rpms)}


def publish_rpms(directories, registry, signer):
    published = present = 0
    for source, rpms in sorted(rpm_groups(directories).items()):
        print(f"== {source}", flush=True)
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            for rpm in rpms:
                kind = "debug" if "-debuginfo-" in rpm.name or "-debugsource-" in rpm.name else "binary"
                extract_rpm(rpm, root / kind)
            found = collect([root / "debug" / "usr" / "lib" / "debug"], [root / "binary"])
            a, b = publish(found, [(root / "debug" / "usr" / "src" / "debug", "/usr/src/debug")], registry, signer,
                           root)
            published, present = published + a, present + b
    return published, present


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="registry and repository, without a tag")
    parser.add_argument("--insecure", action="store_true", help="plain HTTP registry, for tests")
    parser.add_argument("--once", metavar="TAG", help="do nothing if TAG exists; create it after publishing")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("rpms").add_argument("directories", nargs="+")
    trees = commands.add_parser("trees")
    trees.add_argument("--binaries", required=True)
    trees.add_argument("--debug", required=True)
    trees.add_argument("--sources", action="append", default=[], metavar="DIR=PATH")
    args = parser.parse_args(argv)

    registry = Registry(args.repo, args.insecure)
    if args.once and args.once in registry.tags():
        print(f"{args.once} is there already, nothing to do")
        return 0
    key = os.environ.get("SIGNING_KEY")
    if not key:
        raise SystemExit("SIGNING_KEY is not set")
    signer = Signer(key, os.environ.get("SIGNING_PASSPHRASE", ""))
    try:
        if args.command == "rpms":
            published, present = publish_rpms(args.directories, registry, signer)
        else:
            sources = [tuple(value.split("=", 1)) for value in args.sources]
            with tempfile.TemporaryDirectory() as scratch:
                published, present = publish(collect([args.debug], [args.binaries]), sources, registry, signer,
                                             scratch)
        if args.once:
            with tempfile.TemporaryDirectory() as scratch:
                layout = Layout(pathlib.Path(scratch) / "oci")
                layout.finish([])
                registry.push(layout.directory, args.once)
    finally:
        signer.close()
    print(f"{published} published, {present} already there")
    return 0


if __name__ == "__main__":
    sys.exit(main())
