// SPDX-License-Identifier: GPL-3.0-or-later
// Anonymous pulls from an OCI registry. One Registry per request thread: a Soup.Session stays on its thread.

namespace Debuginfod {
    public errordomain Error {
        NOT_FOUND,
        UPSTREAM,
        UNTRUSTED
    }

    public class Registry {
        private const string MANIFEST = "application/vnd.oci.image.manifest.v1+json";
        private const int64 MAX_METADATA = 4 * 1024 * 1024;

        private Soup.Session session;
        private string base_url;
        private string name;
        private string? token = null;

        // repository is "host[:port]/name"
        public Registry (string repository, bool insecure) {
            var slash = repository.index_of_char ('/');
            base_url = (insecure ? "http://" : "https://") + repository.substring (0, slash);
            name = repository.substring (slash + 1);
            session = new Soup.Session ();
            session.timeout = 120;
            session.user_agent = "oculus-debuginfod";
        }

        // The raw manifest of a tag, or NOT_FOUND
        public Bytes manifest (string tag) throws GLib.Error {
            var stream = open ("%s/v2/%s/manifests/%s".printf (base_url, name, tag), MANIFEST);
            return read_all (stream);
        }

        public Bytes small_blob (string digest) throws GLib.Error {
            return read_all (open ("%s/v2/%s/blobs/%s".printf (base_url, name, digest), null));
        }

        public InputStream blob (string digest) throws GLib.Error {
            return open ("%s/v2/%s/blobs/%s".printf (base_url, name, digest), null);
        }

        private static Bytes read_all (InputStream stream) throws GLib.Error {
            var out_stream = new MemoryOutputStream.resizable ();
            var buffer = new uint8[65536];
            size_t n = 0;
            while (stream.read_all (buffer, out n) && n > 0) {
                out_stream.write_all (buffer[0:n], null);
                if (out_stream.get_data_size () > MAX_METADATA) {
                    throw new Error.UPSTREAM ("metadata too large");
                }
            }
            out_stream.close ();
            return out_stream.steal_as_bytes ();
        }

        private InputStream open (string url, string? accept) throws GLib.Error {
            var target = url;
            var authorize = true;
            var asked_for_token = false;
            for (int hop = 0; hop < 6; hop++) {
                var message = new Soup.Message ("GET", target);
                if (message == null) {
                    throw new Error.UPSTREAM ("bad URL %s", target);
                }
                // Redirects are followed here: a blob's CDN URL carries its own authorization and must not get ours
                message.add_flags (Soup.MessageFlags.NO_REDIRECT);
                if (accept != null) {
                    message.request_headers.replace ("Accept", accept);
                }
                if (authorize && token != null) {
                    message.request_headers.replace ("Authorization", "Bearer " + token);
                }
                var stream = session.send (message);
                var status = message.status_code;
                if (status == 200) {
                    return stream;
                }
                stream.close ();
                if (status >= 300 && status < 400) {
                    var location = message.response_headers.get_one ("Location");
                    if (location == null) {
                        throw new Error.UPSTREAM ("redirect without a location");
                    }
                    target = Uri.resolve_relative (target, location, UriFlags.ENCODED);
                    authorize = false;
                } else if (status == 401 && authorize && !asked_for_token) {
                    asked_for_token = true;
                    if (!fetch_token (message.response_headers.get_one ("WWW-Authenticate"))) {
                        throw new Error.NOT_FOUND ("no access");
                    }
                } else if (status == 401 || status == 403 || status == 404) {
                    // ghcr.io answers like this for a package nothing was ever published to
                    throw new Error.NOT_FOUND ("not in %s", name);
                } else {
                    throw new Error.UPSTREAM ("registry answered %u", status);
                }
            }
            throw new Error.UPSTREAM ("too many redirects");
        }

        private bool fetch_token (string? challenge) throws GLib.Error {
            if (challenge == null || !challenge.has_prefix ("Bearer ")) {
                return false;
            }
            var params = Soup.header_parse_param_list (challenge.substring (7));
            var realm = params.lookup ("realm");
            if (realm == null) {
                return false;
            }
            var url = "%s?scope=%s&service=%s".printf (realm,
                Uri.escape_string ("repository:%s:pull".printf (name)),
                Uri.escape_string (params.lookup ("service") ?? ""));
            var message = new Soup.Message ("GET", url);
            var bytes = session.send_and_read (message);
            if (message.status_code != 200) {
                return false;
            }
            var parser = new Json.Parser ();
            parser.load_from_data ((string) bytes.get_data (), (ssize_t) bytes.get_size ());
            var root = parser.get_root ();
            if (root == null || root.get_node_type () != Json.NodeType.OBJECT
                || !root.get_object ().has_member ("token")) {
                return false;
            }
            token = root.get_object ().get_string_member ("token");
            return true;
        }
    }
}
