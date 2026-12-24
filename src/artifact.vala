// SPDX-License-Identifier: GPL-3.0-or-later
// One build-id's artifact: its signed statement says which blobs belong to it (docs/format.md).

namespace Debuginfod {
    public class Layer {
        public string digest;
        public int64 size;

        public Layer (string digest, int64 size) {
            this.digest = digest;
            this.size = size;
        }
    }

    public class Artifact {
        private const string SIGNATURE = "application/vnd.oculus.debuginfo.signature.v1+pgp";

        public string repository;
        public HashTable<string, Layer> layers = new HashTable<string, Layer> (str_hash, str_equal);

        public static bool valid_digest (string digest) {
            return Regex.match_simple ("^sha256:[0-9a-f]{64}$", digest);
        }

        // Fetches and verifies; NOT_FOUND when the repository has no such build-id
        public static Artifact load (Registry registry, string repository, string build_id,
                                     string[] keyrings) throws GLib.Error {
            var signature = registry.small_blob (signature_digest (registry.manifest (build_id)));
            var statement = verify (signature, keyrings);

            var parser = new Json.Parser ();
            parser.load_from_data ((string) statement.get_data (), (ssize_t) statement.get_size ());
            var root = object_of (parser.get_root ());
            if (string_of (root, "type") != "oculus-debuginfo" || string_of (root, "build_id") != build_id) {
                throw new Error.UNTRUSTED ("signed statement is not for %s", build_id);
            }

            var artifact = new Artifact ();
            artifact.repository = repository;
            foreach (var node in array_of (root, "layers").get_elements ()) {
                var item = object_of (node);
                var digest = string_of (item, "digest");
                if (!valid_digest (digest)) {
                    throw new Error.UNTRUSTED ("bad digest in statement");
                }
                artifact.layers.insert (string_of (item, "role"),
                                        new Layer (digest, item.get_int_member_with_default ("size", -1)));
            }
            return artifact;
        }

        private static string signature_digest (Bytes manifest) throws GLib.Error {
            var parser = new Json.Parser ();
            parser.load_from_data ((string) manifest.get_data (), (ssize_t) manifest.get_size ());
            foreach (var node in array_of (object_of (parser.get_root ()), "layers").get_elements ()) {
                var layer = object_of (node);
                if (string_of (layer, "mediaType") == SIGNATURE) {
                    var digest = string_of (layer, "digest");
                    if (valid_digest (digest)) {
                        return digest;
                    }
                }
            }
            throw new Error.UNTRUSTED ("not signed");
        }

        // The signed data, if one of the keyrings vouches for it
        private static Bytes verify (Bytes signature, string[] keyrings) throws GLib.Error {
            string[] argv = { "gpgv", "--quiet" };
            foreach (var keyring in keyrings) {
                argv += "--keyring";
                argv += keyring;
            }
            argv += "--output";
            argv += "-";
            var gpgv = new Subprocess.newv (argv, SubprocessFlags.STDIN_PIPE | SubprocessFlags.STDOUT_PIPE
                                                  | SubprocessFlags.STDERR_PIPE);
            Bytes? output = null;
            Bytes? errors = null;
            gpgv.communicate (signature, null, out output, out errors);
            if (!gpgv.get_successful () || output == null) {
                throw new Error.UNTRUSTED ("signature does not verify");
            }
            return output;
        }

        private static Json.Object object_of (Json.Node? node) throws Error {
            if (node == null || node.get_node_type () != Json.NodeType.OBJECT) {
                throw new Error.UNTRUSTED ("malformed JSON");
            }
            return node.get_object ();
        }

        private static Json.Array array_of (Json.Object object, string member) throws Error {
            var node = object.get_member (member);
            if (node == null || node.get_node_type () != Json.NodeType.ARRAY) {
                throw new Error.UNTRUSTED ("malformed JSON");
            }
            return node.get_array ();
        }

        private static string string_of (Json.Object object, string member) throws Error {
            var node = object.get_member (member);
            if (node == null || node.get_value_type () != typeof (string)) {
                throw new Error.UNTRUSTED ("malformed JSON");
            }
            return node.get_string ();
        }
    }
}
