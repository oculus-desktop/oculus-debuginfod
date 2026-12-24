// SPDX-License-Identifier: GPL-3.0-or-later
// The debuginfod protocol (debuginfod(8), "WEBAPI"): /buildid/<id>/debuginfo, /executable and /source/<path>.
// Each request runs in a worker thread and is answered back on the main loop.

namespace Debuginfod {
    public class Config {
        public string[] repositories = {};
        public string[] keyrings = {};
        public bool insecure = false;
        public Cache cache;
    }

    private class Request {
        public Soup.ServerMessage message;
        public string build_id;
        public string kind;
        public string? source;
        public uint status = 500;
        public string? file = null;
    }

    public class Server : Soup.Server {
        public signal void activity (bool busy);

        private Config config;
        private ThreadPool<Request> workers;
        private int pending = 0;

        public Server (Config config) throws ThreadError {
            Object (server_header: "oculus-debuginfod");
            this.config = config;
            workers = new ThreadPool<Request>.with_owned_data (work, 8, false);
            add_handler ("/buildid", handle);
        }

        // The absolute path a source request names, without "." and ".." and the leading "/"; null if it climbs out
        public static string? normalize (string path) {
            string[] parts = {};
            foreach (var part in path.split ("/")) {
                if (part == "" || part == ".") {
                    continue;
                }
                if (part == "..") {
                    if (parts.length == 0) {
                        return null;
                    }
                    parts.resize (parts.length - 1);
                } else {
                    parts += part;
                }
            }
            return parts.length == 0 ? null : string.joinv ("/", parts);
        }

        private void handle (Soup.Server server, Soup.ServerMessage message, string path,
                             HashTable<string, string>? query) {
            if (message.get_method () != "GET" && message.get_method () != "HEAD") {
                message.set_status (405, null);
                return;
            }
            var parts = path.split ("/", 5);
            // "", "buildid", id, kind[, rest]
            if (parts.length < 4 || !Regex.match_simple ("^[0-9a-f]{8,128}$", parts[2])) {
                message.set_status (400, null);
                return;
            }
            var request = new Request ();
            request.message = message;
            request.build_id = parts[2];
            request.kind = parts[3];
            if (request.kind == "source" && parts.length == 5) {
                request.source = normalize (parts[4]);
            }
            if (!(request.kind == "debuginfo" && parts.length == 4)
                && !(request.kind == "executable" && parts.length == 4)
                && request.source == null) {
                message.set_status (400, null);
                return;
            }
            message.pause ();
            pending++;
            activity (true);
            try {
                workers.add (request);
            } catch (ThreadError e) {
                warning ("%s", e.message);
                respond (request);
            }
        }

        private void work (owned Request request) {
            try {
                request.file = resolve (request);
                request.status = 200;
            } catch (Error.NOT_FOUND e) {
                request.status = 404;
            } catch (GLib.Error e) {
                warning ("%s %s: %s", request.build_id, request.kind, e.message);
                request.status = 502;
            }
            Request done = request;
            Idle.add (() => {
                respond (done);
                return Source.REMOVE;
            });
        }

        private string resolve (Request request) throws GLib.Error {
            foreach (var repository in config.repositories) {
                var registry = new Registry (repository, config.insecure);
                Artifact artifact;
                try {
                    artifact = Artifact.load (registry, repository, request.build_id, config.keyrings);
                } catch (Error.NOT_FOUND e) {
                    continue;
                }
                var role = request.kind == "source" ? "sources" : request.kind;
                var layer = artifact.layers.lookup (role);
                if (layer == null) {
                    throw new Error.NOT_FOUND ("no %s", role);
                }
                var file = config.cache.fetch (registry, layer);
                return request.kind == "source" ? config.cache.member (file, layer.digest, request.source) : file;
            }
            throw new Error.NOT_FOUND ("unknown build-id");
        }

        private void respond (Request request) {
            var message = request.message;
            if (request.status == 200) {
                try {
                    // Mapped, not read: debug files run to gigabytes. It stays valid if the cache is pruned.
                    var bytes = new MappedFile (request.file, false).get_bytes ();
                    message.get_response_headers ().set_content_type ("application/octet-stream", null);
                    message.get_response_headers ().replace ("X-DEBUGINFOD-SIZE", bytes.get_size ().to_string ());
                    if (bytes.get_size () > 0) {
                        message.get_response_body ().append_bytes (bytes);
                    }
                } catch (FileError e) {
                    warning ("%s", e.message);
                    request.status = 500;
                }
            }
            message.set_status (request.status, null);
            message.unpause ();
            pending--;
            activity (pending > 0);
        }
    }
}
