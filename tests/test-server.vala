/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop Project
 */

/*
 * The server asked over HTTP, with a stand-in registry on the loopback. The statements in fixtures/ were signed once
 * with throwaway keys; trusted.gpg is the only keyring given.
 */

const string SIGNATURE = "application/vnd.oculus.debuginfo.signature.v1+pgp";

string fixtures;
string registry_url;
/* digest -> blob, and tag -> manifest */
HashTable<string, Bytes> blobs;
HashTable<string, string> manifests;
uint downloads = 0;
uint tokens_given = 0;
bool token_left_the_registry = false;

Bytes fixture (string name) {
    uint8[] data;
    try {
        FileUtils.get_data (Path.build_filename (fixtures, name), out data);
    } catch (Error e) {
        error ("%s", e.message);
    }

    return new Bytes (data);
}

string add_blob (string name) {
    var bytes = fixture (name);
    var digest = "sha256:" + Checksum.compute_for_bytes (ChecksumType.SHA256, bytes);
    blobs[digest] = bytes;
    return digest;
}

string signed_manifest (string signature) {
    return "{\"layers\":[{\"mediaType\":\"%s\",\"digest\":\"%s\"}]}".printf (SIGNATURE, add_blob (signature));
}

string id (char digit) {
    return string.nfill (40, digit);
}

void reply (Soup.ServerMessage message, uint status, Bytes? body = null) {
    message.set_status (status, null);
    if (body != null) {
        message.get_response_body ().append_bytes (body);
    }
}

/*
 * "closed" turns everyone away; "symbols" wants a token first and keeps its blobs elsewhere, as ghcr.io does.
 */
void registry (Soup.Server server, Soup.ServerMessage message, string path, HashTable<string, string>? query) {
    var authorization = message.get_request_headers ().get_one ("Authorization");
    var parts = path.split ("/");
    if (path == "/token") {
        assert_cmpstr (query["scope"], CompareOperator.EQ, "repository:symbols:pull");
        assert_cmpstr (query["service"], CompareOperator.EQ, "fake");
        tokens_given++;
        reply (message, 200, new Bytes ("{\"token\":\"secret\"}".data));
    } else if (parts[1] == "cdn") {
        token_left_the_registry = token_left_the_registry || authorization != null;
        downloads++;
        reply (message, blobs.contains (parts[2]) ? 200 : 404, blobs[parts[2]]);
    } else if (parts[2] == "closed") {
        reply (message, 401);
    } else if (authorization != "Bearer secret") {
        message.get_response_headers ().replace ("WWW-Authenticate",
            "Bearer realm=\"%s/token\",service=\"fake\"".printf (registry_url));
        reply (message, 401);
    } else if (parts[3] == "blobs") {
        message.get_response_headers ().replace ("Location", "/cdn/" + parts[4]);
        reply (message, 307);
    } else if (parts[4] == id ('4')) {
        reply (message, 500);
    } else if (manifests.contains (parts[4])) {
        reply (message, 200, new Bytes (manifests[parts[4]].data));
    } else {
        reply (message, 404);
    }
}

void serve (Soup.Server server, out string url) {
    try {
        server.listen (new InetSocketAddress.from_string ("127.0.0.1", 0), 0);
    } catch (Error e) {
        error ("%s", e.message);
    }

    url = server.get_uris ().nth_data (0).to_string ();
    url = url.substring (0, url.length - 1);
}

string temporary_directory () {
    try {
        return DirUtils.make_tmp ("debuginfod-XXXXXX");
    } catch (Error e) {
        error ("%s", e.message);
    }
}

class Daemon {
    public Debuginfod.Server server;
    public string url;
    public string cache;
    public bool idle = true;
    private Soup.Session session = new Soup.Session ();

    public Daemon (int64 cache_limit = 1 << 30) {
        cache = temporary_directory ();
        var config = new Debuginfod.Config ();
        config.insecure = true;
        var host = registry_url.substring ("http://".length);
        config.repositories = { host + "/closed", host + "/symbols" };
        config.keyrings = { Path.build_filename (fixtures, "trusted.gpg") };
        try {
            config.cache = new Debuginfod.Cache (cache, cache_limit);
            server = new Debuginfod.Server (config);
        } catch (Error e) {
            error ("%s", e.message);
        }

        server.activity.connect ((busy) => idle = !busy);
        serve (server, out url);
    }

    public uint request (string method, string path, out string body = null, out string? size = null) {
        var message = new Soup.Message (method, url + path);
        var loop = new MainLoop ();
        Bytes? bytes = null;
        session.send_and_read_async.begin (message, Priority.DEFAULT, null, (object, result) => {
            try {
                bytes = session.send_and_read_async.end (result);
            } catch (Error e) {
                error ("%s", e.message);
            }

            loop.quit ();
        });
        loop.run ();
        var text = new StringBuilder ();
        text.append_len ((string) bytes.get_data (), bytes.length);
        body = text.str;
        size = message.response_headers.get_one ("X-DEBUGINFOD-SIZE");
        return message.status_code;
    }
}

/* Each case's own server, on a cache of its own */
Daemon running;

void daemon_up () {
    running = new Daemon ();
}

/* Room for one of the two files the case asks for */
void small_cache_up () {
    running = new Daemon (725);
}

void daemon_down () {
    // GLib also calls this for a case it frees without having run it (-p, a subprocess)
    if (running == null) {
        return;
    }

    running.server.disconnect ();
    try {
        var dir = Dir.open (running.cache);
        unowned string? name;
        while ((name = dir.read_name ()) != null) {
            assert_cmpint (FileUtils.unlink (Path.build_filename (running.cache, name)), CompareOperator.EQ, 0);
        }
    } catch (FileError e) {
        error ("%s", e.message);
    }
    assert_cmpint (DirUtils.remove (running.cache), CompareOperator.EQ, 0);
    running = null;
}

void test_serves_signed_files () {
    string body;
    string? size;
    downloads = 0;
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/debuginfo", out body, out size), CompareOperator.EQ, 200);
    assert_cmpstr (body, CompareOperator.EQ, string.nfill (40, 'x').replace ("x", "the debug symbols\n"));
    assert_cmpstr (size, CompareOperator.EQ, "720");
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/executable", out body), CompareOperator.EQ, 200);
    assert_cmpstr (body, CompareOperator.EQ, "the program\n");
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/source/usr/src/../src/./hello.c", out body), CompareOperator.EQ, 200);
    assert_cmpstr (body, CompareOperator.EQ, "int main (void) { return 0; }\n");
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/source/etc/passwd"), CompareOperator.EQ, 404);
    assert_true (running.idle);
    assert_cmpuint (tokens_given, CompareOperator.GT, 0);
    assert_false (token_left_the_registry);

    /* What was verified once is not downloaded again: only the signature is */
    var before = downloads;
    assert_cmpuint (running.request ("HEAD", "/buildid/" + id ('a') + "/debuginfo"), CompareOperator.EQ, 200);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/source/usr/src/hello.c"), CompareOperator.EQ, 200);
    assert_cmpuint (downloads, CompareOperator.EQ, before + 2);
}

void test_refuses_what_is_not_vouched_for () {
    /* wrong blob, larger than signed, bad digest, stranger's key, another build, unsigned, not a manifest, broken */
    char[] refused = { 'b', 'c', 'd', 'f', '1', '2', '3', '4' };
    foreach (var digit in refused) {
        string body;
        assert_cmpuint (running.request ("GET", "/buildid/" + id (digit) + "/debuginfo", out body), CompareOperator.EQ, 502);
        assert_cmpstr (body, CompareOperator.EQ, "");
    }

    /* Nothing that failed is left behind to be served later */
    try {
        assert_null (Dir.open (running.cache).read_name ());
    } catch (Error e) {
        error ("%s", e.message);
    }
}

void test_not_found_and_bad_requests () {
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('9') + "/debuginfo"), CompareOperator.EQ, 404);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('e') + "/debuginfo"), CompareOperator.EQ, 404);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('e') + "/executable"), CompareOperator.EQ, 200);

    assert_cmpuint (running.request ("POST", "/buildid/" + id ('a') + "/debuginfo"), CompareOperator.EQ, 405);
    assert_cmpuint (running.request ("GET", "/buildid/nothex00/debuginfo"), CompareOperator.EQ, 400);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a')), CompareOperator.EQ, 400);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/secrets"), CompareOperator.EQ, 400);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/source/%2e%2e/%2e%2e/etc/passwd"), CompareOperator.EQ, 400);
}

void test_cache_stays_within_its_limit () {
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/executable"), CompareOperator.EQ, 200);
    assert_cmpuint (running.request ("GET", "/buildid/" + id ('a') + "/debuginfo"), CompareOperator.EQ, 200);
    /* The older file made room; the one just added stays */
    var executable = add_blob ("executable.gz").substring (7);
    var debuginfo = add_blob ("debuginfo.gz").substring (7);
    assert_false (FileUtils.test (Path.build_filename (running.cache, executable), FileTest.EXISTS));
    assert_true (FileUtils.test (Path.build_filename (running.cache, debuginfo), FileTest.EXISTS));
}

void test_normalize () {
    assert_cmpstr (Debuginfod.Server.normalize ("/usr//src/./a.c"), CompareOperator.EQ, "usr/src/a.c");
    assert_cmpstr (Debuginfod.Server.normalize ("usr/src/../a.c"), CompareOperator.EQ, "usr/a.c");
    assert_null (Debuginfod.Server.normalize ("usr/../../a.c"));
    assert_null (Debuginfod.Server.normalize ("usr/.."));
}

int main (string[] args) {
    Test.init (ref args);
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);
    if (Environment.find_program_in_path ("gpgv") == null) {
        return 77;
    }

    fixtures = Environment.get_variable ("FIXTURES");
    blobs = new HashTable<string, Bytes> (str_hash, str_equal);
    manifests = new HashTable<string, string> (str_hash, str_equal);
    add_blob ("debuginfo.gz");
    var executable = add_blob ("executable.gz");
    add_blob ("sources.tar.gz");
    /* What the registry claims to be a blob nobody signed for */
    blobs["sha256:" + string.nfill (64, '0')] = blobs[executable];
    manifests[id ('a')] = signed_manifest ("good.sig");
    manifests[id ('b')] = signed_manifest ("wrong-blob.sig");
    manifests[id ('c')] = signed_manifest ("too-large.sig");
    manifests[id ('d')] = signed_manifest ("bad-digest.sig");
    manifests[id ('e')] = signed_manifest ("no-debuginfo.sig");
    manifests[id ('f')] = signed_manifest ("stranger.sig");
    manifests[id ('1')] = signed_manifest ("good.sig");
    manifests[id ('2')] = "{\"layers\":[]}";
    manifests[id ('3')] = "[]";

    var fake = new Soup.Server (null);
    fake.add_handler (null, registry);
    serve (fake, out registry_url);

    var suite = new TestSuite ("debuginfod");
    suite.add (new TestCase ("serves", daemon_up, test_serves_signed_files, daemon_down));
    suite.add (new TestCase ("refuses", daemon_up, test_refuses_what_is_not_vouched_for, daemon_down));
    suite.add (new TestCase ("not-found", daemon_up, test_not_found_and_bad_requests, daemon_down));
    suite.add (new TestCase ("cache", small_cache_up, test_cache_stays_within_its_limit, daemon_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    Test.add_func ("/debuginfod/normalize", test_normalize);
    return Test.run ();
}
