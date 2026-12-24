// SPDX-License-Identifier: GPL-3.0-or-later
// oculus-debuginfod: serves the debug symbols Oculus publishes to an OCI registry, to debuginfod clients on
// this computer. Started by its socket, and exits again when it has been idle.

namespace Debuginfod {
    private const int DEFAULT_PORT = 8049;
    private const uint IDLE_SECONDS = 600;
    private const int64 CACHE_LIMIT = (int64) 4 * 1024 * 1024 * 1024;

    private static int port = DEFAULT_PORT;
    private static bool insecure = false;
    [CCode (array_length = false, array_null_terminated = true)]
    private static string[]? repositories = null;
    [CCode (array_length = false, array_null_terminated = true)]
    private static string[]? keyrings = null;
    private static string? cache_dir = null;

    private const OptionEntry[] OPTIONS = {
        { "port", 0, 0, OptionArg.INT, ref port, "Port on 127.0.0.1, without socket activation", "PORT" },
        { "repository", 0, 0, OptionArg.STRING_ARRAY, ref repositories, "Where to look (repeatable)", "HOST/NAME" },
        { "keyring", 0, 0, OptionArg.FILENAME_ARRAY, ref keyrings, "Trusted keys (repeatable)", "FILE" },
        { "cache-dir", 0, 0, OptionArg.FILENAME, ref cache_dir, "Where to keep what was downloaded", "DIR" },
        { "insecure", 0, 0, OptionArg.NONE, ref insecure, "Plain HTTP to the registry, for tests", null },
        { null }
    };

    private static string[] installed_keyrings () {
        string[] found = {};
        var directory = Path.build_filename (Config_DATADIR, "oculus-debuginfod", "keys");
        try {
            var dir = Dir.open (directory);
            string? name;
            while ((name = dir.read_name ()) != null) {
                if (name.has_suffix (".gpg")) {
                    found += Path.build_filename (directory, name);
                }
            }
        } catch (FileError e) {
            warning ("%s", e.message);
        }
        return found;
    }

    public static int main (string[] args) {
        try {
            var context = new OptionContext (null);
            context.add_main_entries (OPTIONS, null);
            context.parse (ref args);

            var config = new Config ();
            config.insecure = insecure;
            config.repositories = repositories ?? new string[] {
                "ghcr.io/oculus-desktop/debuginfo/rpm",
                "ghcr.io/oculus-desktop/debuginfo/flatpak"
            };
            config.keyrings = keyrings ?? installed_keyrings ();
            if (config.keyrings.length == 0) {
                printerr ("no trusted keys, nothing could be verified\n");
                return 1;
            }
            // systemd sets CACHE_DIRECTORY from CacheDirectory=
            var directory = cache_dir ?? Environment.get_variable ("CACHE_DIRECTORY")
                ?? Path.build_filename (Environment.get_user_cache_dir (), "oculus-debuginfod");
            config.cache = new Cache (directory, CACHE_LIMIT);

            var server = new Server (config);
            var loop = new MainLoop ();
            var activated = Environment.get_variable ("LISTEN_FDS") == "1"
                && Environment.get_variable ("LISTEN_PID") == ((int) Posix.getpid ()).to_string ();
            if (activated) {
                server.listen_socket (new Socket.from_fd (3), 0);
                uint idle = 0;
                server.activity.connect ((busy) => {
                    if (idle != 0) {
                        Source.remove (idle);
                        idle = 0;
                    }
                    if (!busy) {
                        idle = Timeout.add_seconds (IDLE_SECONDS, () => {
                            loop.quit ();
                            idle = 0;
                            return Source.REMOVE;
                        });
                    }
                });
                server.activity (false);
            } else {
                server.listen (new InetSocketAddress.from_string ("127.0.0.1", port), 0);
            }
            loop.run ();
        } catch (GLib.Error e) {
            printerr ("%s\n", e.message);
            return 1;
        }
        return 0;
    }
}
