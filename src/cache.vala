// SPDX-License-Identifier: GPL-3.0-or-later
// Verified, unpacked blobs on disk, named by the digest of the packed blob. A file appears only once its
// blob has matched the signed digest, so whatever is here can be served.

namespace Debuginfod {
    public class Cache {
        private string directory;
        private int64 limit;

        public Cache (string directory, int64 limit) throws GLib.Error {
            this.directory = directory;
            this.limit = limit;
            if (DirUtils.create_with_parents (directory, 0700) != 0) {
                throw new Error.UPSTREAM ("cannot create %s", directory);
            }
        }

        public string? lookup (string digest) {
            var path = path_of (digest);
            if (!FileUtils.test (path, FileTest.IS_REGULAR)) {
                return null;
            }
            // Recently used files are pruned last
            try {
                File.new_for_path (path).set_attribute_uint64 (FileAttribute.TIME_MODIFIED,
                    get_real_time () / 1000000, FileQueryInfoFlags.NONE);
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
            return path;
        }

        public string fetch (Registry registry, Layer layer) throws GLib.Error {
            var found = lookup (layer.digest);
            if (found != null) {
                return found;
            }
            var packed = temporary ();
            var unpacked = temporary ();
            try {
                download (registry.blob (layer.digest), packed, layer);
                unpack (packed, unpacked);
                var path = path_of (layer.digest);
                if (FileUtils.rename (unpacked, path) != 0) {
                    throw new Error.UPSTREAM ("cannot write %s", path);
                }
                prune (path);
                return path;
            } finally {
                FileUtils.unlink (packed);
                FileUtils.unlink (unpacked);
            }
        }

        private string path_of (string digest) {
            return Path.build_filename (directory, digest.substring ("sha256:".length));
        }

        private string temporary () throws GLib.Error {
            var path = Path.build_filename (directory, "partial-XXXXXX");
            var fd = FileUtils.mkstemp (path);
            if (fd < 0) {
                throw new Error.UPSTREAM ("cannot write in %s", directory);
            }
            FileUtils.close (fd);
            return path;
        }

        private static void download (InputStream stream, string target, Layer layer) throws GLib.Error {
            var checksum = new Checksum (ChecksumType.SHA256);
            var out_stream = File.new_for_path (target).replace (null, false, FileCreateFlags.PRIVATE);
            var buffer = new uint8[1 << 20];
            int64 total = 0;
            ssize_t n;
            while ((n = stream.read (buffer)) > 0) {
                total += n;
                if (layer.size >= 0 && total > layer.size) {
                    throw new Error.UNTRUSTED ("blob is larger than signed");
                }
                checksum.update (buffer, n);
                out_stream.write_all (buffer[0:n], null);
            }
            out_stream.close ();
            if ("sha256:" + checksum.get_string () != layer.digest) {
                throw new Error.UNTRUSTED ("blob does not match its signed digest");
            }
        }

        private static void unpack (string source, string target) throws GLib.Error {
            var archive = new Archive.Read ();
            archive.support_filter_all ();
            archive.support_format_raw ();
            archive.support_format_empty ();
            unowned Archive.Entry entry;
            if (archive.open_filename (source, 1 << 16) != Archive.Result.OK
                || archive.next_header (out entry) != Archive.Result.OK) {
                throw new Error.UPSTREAM ("cannot unpack: %s", archive.error_string () ?? "empty");
            }
            var out_stream = File.new_for_path (target).replace (null, false, FileCreateFlags.PRIVATE);
            var buffer = new uint8[1 << 20];
            ssize_t n;
            while ((n = (ssize_t) archive.read_data (buffer)) > 0) {
                out_stream.write_all (buffer[0:n], null);
            }
            if (n < 0) {
                throw new Error.UPSTREAM ("cannot unpack: %s", archive.error_string () ?? "corrupt");
            }
            out_stream.close ();
        }

        // One file of a cached sources tarball, itself cached
        public string member (string tarball, string digest, string name) throws GLib.Error {
            var key = "sha256:" + Checksum.compute_for_string (ChecksumType.SHA256, digest + "\n" + name);
            var found = lookup (key);
            if (found != null) {
                return found;
            }
            var archive = new Archive.Read ();
            archive.support_format_tar ();
            if (archive.open_filename (tarball, 1 << 16) != Archive.Result.OK) {
                throw new Error.UPSTREAM ("cannot read sources");
            }
            unowned Archive.Entry entry;
            while (archive.next_header (out entry) == Archive.Result.OK) {
                if (entry.pathname () != name) {
                    continue;
                }
                var partial = temporary ();
                try {
                    var out_stream = File.new_for_path (partial).replace (null, false, FileCreateFlags.PRIVATE);
                    var buffer = new uint8[1 << 16];
                    ssize_t n;
                    while ((n = (ssize_t) archive.read_data (buffer)) > 0) {
                        out_stream.write_all (buffer[0:n], null);
                    }
                    out_stream.close ();
                    var path = path_of (key);
                    FileUtils.rename (partial, path);
                    return path;
                } finally {
                    FileUtils.unlink (partial);
                }
            }
            throw new Error.NOT_FOUND ("no such source file");
        }

        // Removes the files used longest ago until the cache fits, but never the one just added
        private void prune (string keep) {
            try {
                var files = new List<FileInfo> ();
                var enumerator = File.new_for_path (directory).enumerate_children (
                    "standard::name,standard::size,time::modified", FileQueryInfoFlags.NOFOLLOW_SYMLINKS);
                FileInfo info;
                int64 total = 0;
                while ((info = enumerator.next_file ()) != null) {
                    total += info.get_size ();
                    files.prepend (info);
                }
                files.sort ((a, b) => a.get_modification_date_time ().compare (b.get_modification_date_time ()));
                foreach (unowned FileInfo file in files) {
                    if (total <= limit) {
                        break;
                    }
                    var path = Path.build_filename (directory, file.get_name ());
                    if (path == keep || file.get_name ().has_prefix ("partial-")) {
                        continue;
                    }
                    if (FileUtils.unlink (path) == 0) {
                        total -= file.get_size ();
                    }
                }
            } catch (GLib.Error e) {
                warning ("cannot prune the cache: %s", e.message);
            }
        }
    }
}
