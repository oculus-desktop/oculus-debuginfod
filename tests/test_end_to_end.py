#!/usr/bin/env python3
"""Publish real debug symbols to a registry and read them back through the daemon.

usage: test_end_to_end.py <oculus-debuginfod binary>

Needs DEBUGINFOD_TEST_REGISTRY, a plain-HTTP registry such as 127.0.0.1:5097 (tests/run.sh starts one), and gcc,
eu-strip, gpg, skopeo, zstd and rpmbuild. Without the registry the test is skipped.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("publish", ROOT / "publish" / "publish-debuginfo.py")
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)

REGISTRY = os.environ.get("DEBUGINFOD_TEST_REGISTRY")
DAEMON = None

PROGRAM = """#include <stdio.h>
#include <stdlib.h>
static void crash_here (int *p) { *p = %d; }
int main (int argc, char **argv) {
    puts ("about to crash");
    if (argc > 1) crash_here (NULL);
    return 0;
}
"""

SPEC = """Name: symboltest
Version: 1.0
Release: 1
Summary: test
License: GPL-3.0-or-later
%description
test
%prep
%setup -q -c -T
cp %{_sourcedir}/hello.c .
%build
gcc -g -O0 -Wl,--build-id=sha1 -o symboltest hello.c
%install
install -Dm755 symboltest %{buildroot}/usr/bin/symboltest
%files
/usr/bin/symboltest
"""


def run(*command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, **kwargs)


def make_key(directory, name, passphrase=""):
    """(armored secret key, binary public keyring file)"""
    home = directory / name
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", str(home), "--batch", "--pinentry-mode", "loopback", "--passphrase", passphrase]
    run(*gpg, "--quick-generate-key", f"{name} <{name}@example.invalid>", "rsa3072", "sign", "never")
    secret = run(*gpg, "--armor", "--export-secret-keys").stdout.decode()
    public = directory / f"{name}.gpg"
    public.write_bytes(run(*gpg, "--export").stdout)
    run("gpgconf", "--homedir", str(home), "--kill", "all")
    return secret, public


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        root = cls.root = pathlib.Path(cls.scratch.name)
        cls.namespace = f"test-{uuid.uuid4().hex[:8]}"
        cls.trees_repo = f"{REGISTRY}/{cls.namespace}/flatpak"
        cls.rpm_repo = f"{REGISTRY}/{cls.namespace}/rpm"
        cls.secret, cls.public = make_key(root, "trusted", "open sesame")
        cls.other_secret, _ = make_key(root, "stranger")

        cls.binaries, cls.debug, cls.sources = root / "bin", root / "debug", root / "src"
        for directory in (cls.binaries, cls.debug, cls.sources):
            directory.mkdir()
        source = cls.sources / "hello.c"
        source.write_text(PROGRAM % 42)
        cls.binary = cls.binaries / "hello"
        run("gcc", "-g", "-O0", "-Wl,--build-id=sha1", "-o", str(cls.binary), str(source))
        run("eu-strip", "--remove-comment", "-f", str(cls.debug / "hello.debug"), str(cls.binary))
        cls.id = publish.build_id(str(cls.binary))

        signer = publish.Signer(cls.secret, "open sesame")
        cls.registry = publish.Registry(cls.trees_repo, insecure=True)
        (root / "scratch").mkdir()
        publish.publish(publish.collect([cls.debug], [cls.binaries]), [(cls.sources, str(cls.sources))],
                        cls.registry, signer, root / "scratch")
        signer.close()

        port = free_port()
        cls.url = f"http://127.0.0.1:{port}"
        cls.daemon = subprocess.Popen([DAEMON, "--insecure", f"--port={port}", f"--keyring={cls.public}",
                                       f"--repository={cls.rpm_repo}", f"--repository={cls.trees_repo}",
                                       f"--cache-dir={root / 'cache'}"])
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.daemon.terminate()
        cls.daemon.wait()
        cls.scratch.cleanup()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.url + path, timeout=120) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as e:
            return e.code, b""

    def test_build_id_of_the_split_file_matches(self):
        self.assertEqual(publish.build_id(str(self.debug / "hello.debug")), self.id)
        self.assertIsNone(publish.build_id(str(self.sources / "hello.c")))

    def test_files_come_back_byte_identical(self):
        self.assertEqual(self.get(f"/buildid/{self.id}/debuginfo"), (200, (self.debug / "hello.debug").read_bytes()))
        self.assertEqual(self.get(f"/buildid/{self.id}/executable"), (200, self.binary.read_bytes()))
        source = self.sources / "hello.c"
        self.assertEqual(self.get(f"/buildid/{self.id}/source{source}"), (200, source.read_bytes()))
        self.assertEqual(self.get(f"/buildid/{self.id}/source{self.sources}/x/../hello.c")[0], 200)

    def test_unknown_things_are_not_found(self):
        self.assertEqual(self.get(f"/buildid/{'0' * 40}/debuginfo")[0], 404)
        self.assertEqual(self.get(f"/buildid/{self.id}/source/etc/passwd")[0], 404)
        self.assertEqual(self.get(f"/buildid/{self.id}/source/%2e%2e/%2e%2e/etc/passwd")[0], 400)
        self.assertEqual(self.get("/buildid/nothex/debuginfo")[0], 400)

    def test_publishing_again_does_nothing(self):
        signer = publish.Signer(self.secret, "open sesame")
        try:
            again = publish.publish(publish.collect([self.debug], [self.binaries]), [],
                                    publish.Registry(self.trees_repo, insecure=True), signer, self.root)
        finally:
            signer.close()
        self.assertEqual(again, (0, 1))

    def forge(self, tag, layers):
        directory = self.root / f"forge-{tag[:8]}"
        layout = publish.Layout(directory / "oci")
        layout.finish(layers(layout))
        publish.Registry(self.trees_repo, insecure=True).push(layout.directory, tag)

    def payload(self, layout):
        path = self.root / "payload.zst"
        publish.compress(self.binary, path)
        return layout.add_file(path, publish.MEDIA["debuginfo"])

    def signed(self, layout, build_id, layer, secret, passphrase=""):
        signer = publish.Signer(secret, passphrase)
        try:
            return layout.add_bytes(signer.sign(publish.statement(build_id, [layer])), publish.MEDIA["signature"])
        finally:
            signer.close()

    def test_unsigned_artifacts_are_refused(self):
        self.forge("a" * 40, lambda layout: [self.payload(layout)])
        self.assertEqual(self.get(f"/buildid/{'a' * 40}/debuginfo")[0], 502)

    def test_a_stranger_cannot_sign(self):
        def layers(layout):
            layer = self.payload(layout)
            return [layer, self.signed(layout, "b" * 40, layer, self.other_secret)]
        self.forge("b" * 40, layers)
        self.assertEqual(self.get(f"/buildid/{'b' * 40}/debuginfo")[0], 502)

    def test_a_statement_for_another_build_is_refused(self):
        def layers(layout):
            layer = self.payload(layout)
            return [layer, self.signed(layout, self.id, layer, self.secret, "open sesame")]
        self.forge("c" * 40, layers)
        self.assertEqual(self.get(f"/buildid/{'c' * 40}/debuginfo")[0], 502)

    def test_only_signed_layers_are_served(self):
        # The manifest offers another debuginfo blob than the one signed for: the signed one is what counts
        def layers(layout):
            signed_for = self.payload(layout)
            other = self.root / "other.zst"
            publish.compress(self.sources / "hello.c", other)
            swapped = layout.add_file(other, publish.MEDIA["debuginfo"])
            return [swapped, self.signed(layout, "d" * 40, signed_for, self.secret, "open sesame")]
        self.forge("d" * 40, layers)
        status, body = self.get(f"/buildid/{'d' * 40}/debuginfo")
        # The signed blob was never uploaded here unless the registry has it from another tag
        self.assertIn((status, body), [(200, self.binary.read_bytes()), (404, b""), (502, b"")])

    def test_rpms(self):
        top = self.root / "rpmbuild"
        (top / "SOURCES").mkdir(parents=True)
        (top / "SOURCES" / "hello.c").write_text(PROGRAM % 7)
        (top / "symboltest.spec").write_text(SPEC)
        run("rpmbuild", "-bb", "--define", f"_topdir {top}", str(top / "symboltest.spec"))
        environment = dict(os.environ, SIGNING_KEY=self.secret, SIGNING_PASSPHRASE="open sesame")
        command = [sys.executable, str(ROOT / "publish" / "publish-debuginfo.py"), "--insecure",
                   f"--repo={self.rpm_repo}", "--once=backfill-done", "rpms", str(top / "RPMS")]
        first = run(*command, env=environment).stdout.decode()
        self.assertNotIn("0 published", first)
        self.assertIn("nothing to do", run(*command, env=environment).stdout.decode())

        unpacked = self.root / "unpacked"
        for rpm in (top / "RPMS").rglob("symboltest-1.0*.rpm"):
            publish.extract_rpm(rpm, unpacked)
        program = unpacked / "usr" / "bin" / "symboltest"
        found = publish.build_id(str(program))
        status, body = self.get(f"/buildid/{found}/executable")
        self.assertEqual((status, body), (200, program.read_bytes()))

        # What a developer does: a core, and a debugger that has nothing but the build-ids to go on
        core_dir = self.root / "core"
        core_dir.mkdir()
        core = core_dir / "core"
        subprocess.run(["gdb", "-batch", "-ex", "run", "-ex", f"generate-core-file {core}", "--args",
                        str(program), "crash"], capture_output=True)
        self.assertTrue(core.exists(), "gdb made no core file")
        program.unlink()
        environment = dict(os.environ, DEBUGINFOD_URLS=self.url,
                           DEBUGINFOD_CACHE_PATH=str(self.root / "client-cache"))
        trace = subprocess.run(["gdb", "-batch", "-iex", "set debuginfod enabled on", "-ex", f"core-file {core}",
                                "-ex", "bt", "-ex", "frame 0", "-ex", "list"],
                               capture_output=True, env=environment).stdout.decode()
        self.assertRegex(trace, r"crash_here \(.*\) at .*hello\.c:3")
        self.assertIn("*p = 7", trace)


if __name__ == "__main__":
    if not REGISTRY:
        print("DEBUGINFOD_TEST_REGISTRY is not set: skipped")
        sys.exit(77)
    DAEMON = str(pathlib.Path(sys.argv.pop(1)).resolve())
    unittest.main()
