#!/usr/bin/env python3
"""Linux/Unix loopback qualification against real installed PHP-FPM, not a mock."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL = ROOT / "examples/php/external.toml"
MANAGED = ROOT / "examples/php/managed.toml"
PHP = """<?php
header('Content-Type: application/json');
header('Cache-Control: public, max-age=60');
switch ($_SERVER['REQUEST_URI']) {
    case '/index.php?upload':
        $input = file_get_contents('php://input');
        echo json_encode([$_SERVER['CONTENT_LENGTH'], strlen($input), hash('sha256', $input)]);
        exit;
    case '/sets-cookie': header('Set-Cookie: fixture=1'); break;
    case '/private': header('Cache-Control: private, max-age=60'); break;
    case '/no-store': header('Cache-Control: no-store'); break;
    case '/no-cache': header('Cache-Control: no-cache'); break;
    case '/uncacheable': header('X-Do-Not-Store: yes'); break;
    case '/zero': header('X-Accel-Expires: 0'); break;
    case '/zero-age': header('Cache-Control: max-age=0'); break;
    case '/expire': header('Cache-Control: public, max-age=1'); break;
    case '/implicit': header_remove('Cache-Control'); break;
    case '/browser-only': header('Cache-Control: max-age=60'); break;
    case '/shared': header('Cache-Control: s-maxage=60'); break;
    case '/agent': header('Vary: User-Agent'); break;
    case '/bad-status': http_response_code(404); break;
    case '/languages': header('Vary: Accept-Language'); break;
    case '/star': header('Vary: *'); break;
    case '/slow': usleep(200000); break;
    case '/download': header('X-Accel-Redirect: /downloads/daily.txt'); break;
}
switch ($_GET['offload'] ?? '') {
    case 'accel':
        header('Content-Disposition: attachment; filename="daily.txt"');
        header('X-Accel-Redirect: /downloads/daily.txt');
        break;
    case 'sendfile':
        header('Content-Disposition: attachment; filename="daily.txt"');
        header('X-Sendfile: ' . __DIR__ . '/downloads/daily.txt');
        break;
    case 'conflict':
        header('X-Accel-Redirect: /downloads/daily.txt');
        header('X-Sendfile: ' . __DIR__ . '/downloads/daily.txt');
        break;
    case 'denied': header('X-Accel-Redirect: /style.css'); break;
    case 'script': header('X-Accel-Redirect: /downloads/secret.php'); break;
    case 'space': header('X-Accel-Redirect: /downloads/two%20words.txt'); break;
    case 'expiry': header('X-Accel-Expires: 0'); break;
    case 'fresh':
        header_remove('Cache-Control');
        header('X-Accel-Expires: 120');
        break;
    case 'cookie':
        header('Set-Cookie: fixture=1');
        header('X-Accel-Expires: 120');
        break;
}
$counter = __DIR__ . '/counter';
$n = file_exists($counter) ? (int)file_get_contents($counter) : 0;
file_put_contents($counter, (string)($n + 1));
echo json_encode([
    'method' => $_SERVER['REQUEST_METHOD'],
    'script' => $_SERVER['SCRIPT_NAME'],
    'document_uri' => $_SERVER['DOCUMENT_URI'],
    'document_root' => $_SERVER['DOCUMENT_ROOT'],
    'translated' => $_SERVER['PATH_TRANSLATED'] ?? '',
    'filename' => $_SERVER['SCRIPT_FILENAME'],
    'uri' => $_SERVER['REQUEST_URI'],
    'query' => $_SERVER['QUERY_STRING'],
    'path_info' => $_SERVER['PATH_INFO'] ?? '',
    'length' => $_SERVER['CONTENT_LENGTH'] ?? '',
    'body' => file_get_contents('php://input'),
    'client_present' => !empty($_SERVER['REMOTE_ADDR']) && isset($_SERVER['REMOTE_PORT']),
    'agent_present' => isset($_SERVER['HTTP_USER_AGENT']),
    'counter' => $n + 1
]);
"""


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def prepare(source, listen, fpm):
    source = replace_once(source, 'listen = ["127.0.0.1:8080"]',
                          f'listen = ["127.0.0.1:{listen}"]')
    return replace_once(source, 'tcp = "127.0.0.1:9000"', f'tcp = "127.0.0.1:{fpm}"')


@contextmanager
def running(command, ready_port=None):
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            if ready_port is not None:
                deadline = time.monotonic() + 15
                while True:
                    assert process.poll() is None, "process exited before readiness"
                    try:
                        with socket.create_connection(("127.0.0.1", ready_port), timeout=0.2):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise AssertionError("readiness timeout") from None
                        time.sleep(0.05)
            yield process
        except Exception:
            log.seek(0)
            print(log.read(8192).decode(errors="replace"))
            raise
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise


@contextmanager
def gateway(root, source, listen):
    config = root / "fluxheim.toml"
    config.write_text(source)
    command = [str(ROOT / "target/debug/fluxheim"), "--config", str(config)]
    subprocess.run(command + ["--validate-config"], check=True, timeout=20,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    with running(command, listen) as process:
        yield process


def request(listen, path="/index.php", method="GET", body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", listen, timeout=15)
    try:
        conn.request(method, path, body=body, headers={"Host": "php.example.test", **(headers or {})})
        response = conn.getresponse()
        data = response.read(8193)
        assert len(data) <= 8192
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), data
    finally:
        conn.close()


def common_checks(listen):
    status, fields, data = request(listen, "/index.php?hello=world", "POST", b"sample-body")
    assert status == 200, (status, data)
    parsed = json.loads(data)
    assert parsed["method"] == "POST" and parsed["body"] == "sample-body"
    assert parsed["length"] == str(len(b"sample-body"))
    assert parsed["script"] == "/index.php" and parsed["query"] == "hello=world"
    assert "x-powered-by" not in fields
    assert request(listen, "/style.css")[2] == b"body{}"
    assert request(listen, "/article/hello")[0] == 200
    assert request(listen, "/missing.php")[0] == 404
    assert request(listen, "/wp-content/uploads/payload.php")[0] == 403
    assert request(listen, "/wp-content/uploads/photo.txt")[2] == b"public asset"
    assert request(listen, "/.env")[0] == 403
    assert request(listen, "/index.php/user")[0] == 403
    assert request(listen, method="HEAD")[2] == b""
    with socket.create_connection(("127.0.0.1", listen), timeout=5) as sock:
        sock.sendall(b"POST /index.php HTTP/1.1\r\nHost: php.example.test\r\n"
                     b"Content-Length: 1048577\r\nConnection: close\r\n\r\n")
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert response.status == 413
        response.close()


PHP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


def method_checks(root, listen, allowed=PHP_METHODS):
    counter = root / "public" / "counter"
    for method in (*PHP_METHODS, "PROPFIND", "TRACE"):
        before = int(counter.read_text()) if counter.exists() else 0
        body = b"sample" if method in ("POST", "PUT", "PATCH", "DELETE") else None
        status, fields, data = request(listen, method=method, body=body)
        if method not in allowed:
            assert status == 405, (method, status)
            assert fields["allow"] == ", ".join(allowed)
            assert int(counter.read_text()) == before, method
            if method == "HEAD":
                assert data == b""
            continue
        assert status == 200 and int(counter.read_text()) == before + 1, (method, status)
        if method == "HEAD":
            assert data == b""
        else:
            decoded = json.loads(data)
            assert decoded["method"] == method
            assert decoded["body"] == (body or b"").decode()


def directory_checks(listen, prefix=""):
    for path in ("/blog", "/news%20desk"):
        for suffix in ("?keep=1&next=%2Fpath%2Bv", "?", ""):
            target = prefix + path
            status, fields, _ = request(listen, target + suffix)
            assert status == 308 and fields["location"] == target + "/" + suffix, fields
            assert fields["cache-control"] == "private, no-store"
        data = json.loads(request(listen, target + "/?keep=1")[2])
        script = path.replace("%20", " ") + "/index.php"
        assert data["script"] == data["document_uri"] == script
        assert data["uri"] == path + "/?keep=1" and data["query"] == "keep=1"
        assert Path(data["filename"]).parts[-2:] == (script.split("/")[1], "index.php")
        assert data["path_info"] == ""
    assert json.loads(request(listen, prefix + "/")[2])["script"] == "/index.php"


def offload_checks(root, source, listen):
    enabled = replace_once(source, 'enabled = true', '''enabled = true
offload_path_prefixes = ["/downloads/"]
offload_extensions = ["txt"]''')
    with gateway(root, enabled, listen):
        for mode in ("accel", "sendfile"):
            path = "/index.php?offload=" + mode
            status, fields, data = request(listen, path)
            assert (status, data) == (200, b"download"), (mode, status, data)
            assert fields["cache-control"] == "private, no-store"
            assert fields["content-type"].startswith("text/plain")
            assert fields["content-disposition"] == 'attachment; filename="daily.txt"'
            assert not {"x-accel-redirect", "x-sendfile", "x-accel-expires"}.intersection(fields)
            status, _, data = request(listen, path, headers={"If-None-Match": fields["etag"]})
            assert status == 304 and data == b""
            status, headers, data = request(listen, path, "HEAD")
            assert status == 200 and headers["content-length"] == "8" and data == b""
            status, headers, data = request(listen, path, headers={"Range": "bytes=1-3"})
            assert (status, data, headers.get("content-range")) == (206, b"own", "bytes 1-3/8")
            assert request(listen, path, headers={"Range": "bytes=20-"})[0] == 416
            assert request(listen, path, "POST")[0] == 502
        assert request(listen, "/index.php?offload=space")[2] == b"space"
        for mode in ("conflict", "denied", "script"):
            status, headers, data = request(listen, "/index.php?offload=" + mode)
            assert status == 502 and b"<?php" not in data and b"script" not in data


def upload_checks(root, source, listen, *, measure=False):
    # Hold the last bytes until all three HTTP uploads are in progress.
    threshold = 65536
    size = 4 * 1024 * 1024
    spool = root / "incoming"
    large = source.replace('max_request_body_bytes = "1MiB"', 'max_request_body_bytes = "5MiB"')
    direct = replace_once(large, 'enabled = true', '''enabled = true
request_body_spool_threshold_bytes = "64KiB"
request_body_spool_dir = "incoming"''')

    limited = replace_once(direct, "[server.process]", "[server.process]\nmax_php_uploads = 1")
    with gateway(root, limited, listen):
        # A partial upload owns the sole process slot before FastCGI runs.
        with socket.create_connection(("127.0.0.1", listen), timeout=5) as first:
            first.sendall(b"PUT /index.php?upload HTTP/1.1\r\nHost: php.example.test\r\n"
                          b"Content-Length: 65538\r\nConnection: close\r\n\r\n" + b"a" * (threshold + 1))
            deadline = time.monotonic() + 3
            while not spool.is_dir():
                assert time.monotonic() < deadline, "upload did not open a spool"
                time.sleep(0.01)
            assert request(listen, "/index.php?upload", "PUT", b"b" * (threshold + 1))[0] == 503
            first.sendall(b"a")
            response = http.client.HTTPResponse(first)
            response.begin()
            assert response.status == 200 and len(response.read(8193)) < 8193
        assert request(listen, "/index.php?upload", "PUT", b"c" * (threshold + 1))[0] == 200
    spool.rmdir()

    def check(data, body, chunked):
        headers = {} if chunked else {"Content-Length": str(len(data))}
        status, _, reply = request(listen, "/index.php?upload", "PUT", body, headers)
        assert status == 200, (status, reply[:100])
        assert json.loads(reply) == [str(len(data)), len(data), hashlib.sha256(data).hexdigest()]

    def concurrent(index):
        data = bytes([index + 1]) * size

        def pieces():
            for offset in range(0, size - threshold, threshold):
                yield data[offset:offset + threshold]
            barrier.wait(timeout=10)
            yield data[-threshold:]

        check(data, pieces(), index != 0)

    for mode, recipe in ([("memory", large), ("spool", direct)] if measure else [("spool", direct)]):
        barrier = threading.Barrier(3)
        with gateway(root, recipe, listen) as process:
            for n in (threshold - 1, threshold, threshold + 1):
                data = (b"a" * (n - 1)) + b"z"
                check(data, data, False)
                check(data, iter((data[:17], data[17:])), True)
                if n <= threshold:
                    assert not spool.exists()
            with ThreadPoolExecutor(max_workers=3) as workers:
                list(workers.map(concurrent, range(3)))
            if measure:
                fields = Path(f"/proc/{process.pid}/status").read_text().splitlines()
                print(f"PHP uploads ({mode}, 3 x 4 MiB):", next(v for v in fields if v.startswith("VmHWM:")))
        if mode == "spool":
            assert spool.is_dir() and not list(spool.iterdir())
            spool.rmdir()
    print("PHP upload: fixed and chunked, exact threshold, three concurrent 4 MiB digests: ok")


def characterize(root, source, listen, *, measure=False):
    upload_checks(root, source, listen, measure=measure)
    with gateway(root, source, listen):
        common_checks(listen)
        method_checks(root, listen)
        directory_checks(listen)
        assert request(listen, "/index.php?offload=accel")[0] == 502
        for mode, control in (("expiry", "private, no-store"), ("fresh", "max-age=120"),
                              ("cookie", "private, no-store")):
            status, fields, data = request(listen, "/index.php?offload=" + mode)
            assert status == 200 and json.loads(data)["query"] == "offload=" + mode
            assert fields["cache-control"] == control
            assert "x-accel-expires" not in fields

    # An explicit PHP action does not inherit static fallback for declined assets.
    route = source.replace("[vhosts.php", "[vhosts.routes.php")
    route = replace_once(route, "[vhosts.routes.php]",
                         '[[vhosts.routes]]\nname = "php-route"\npath_prefix = "/"\n\n[vhosts.routes.php]')
    route = route.split("[vhosts.web]", 1)[0]
    with gateway(root, route, listen):
        assert request(listen)[0] == 200
        method_checks(root, listen)
        assert request(listen, "/style.css")[0] == 404
        directory_checks(listen)

    mounted = replace_once(route, 'path_prefix = "/"', 'path_prefix = "/app"\nstrip_prefix = "/app"')
    with gateway(root, mounted, listen):
        directory_checks(listen, "/app")
        assert request(listen, "/app?mounted")[1]["location"] == "/app/?mounted"

    mapped = replace_once(mounted, 'strip_prefix = "/app"', 'strip_prefix = "/app"\nrewrite_prefix = "/blog"')
    with gateway(root, mapped, listen):
        assert request(listen, "/app?keep=1")[1]["location"] == "/app/?keep=1"
        data = json.loads(request(listen, "/app/?keep=1")[2])
        assert data["script"] == "/blog/index.php"
        assert data["uri"] == "/blog/?keep=1"

    for recipe in (source, route):
        restricted = replace_once(recipe, 'enabled = true', 'enabled = true\nallowed_methods = ["GET", "POST"]')
        with gateway(root, restricted, listen):
            method_checks(root, listen, ("GET", "POST"))
        suppressed = replace_once(recipe, 'enabled = true', '''enabled = true
pass_request_body = false
request_body_spool_threshold_bytes = "32B"
request_body_spool_dir = "unused-spool"''')
        suppressed = replace_once(suppressed, "max_in_flight = 4\nmax_request_body_bytes = \"1MiB\"",
                                  "max_in_flight = 4\nmax_request_body_bytes = \"256B\"")
        with gateway(root, suppressed, listen):
            for data in (b"", b"x" * 32, b"x" * 256):
                status, _, reply = request(listen, method="POST", body=data)
                assert status == 200, status
                app = json.loads(reply)
                assert (app["method"], app["length"], app["body"]) == ("POST", "0", "")
            before = (root / "public/counter").read_text()
            assert request(listen, method="POST", body=b"x" * 257)[0] == 413
            assert (root / "public/counter").read_text() == before
            assert not (root / "unused-spool").exists()

    split = replace_once(source, 'path_info = "disabled"', 'path_info = "split"')
    with gateway(root, split, listen):
        data = json.loads(request(listen, "/index.php/user/1?x=2")[2])
        assert data["path_info"] == "/user/1" and data["query"] == "x=2"
        assert Path(data["translated"]).parts[-2:] == ("user", "1")
        assert data["document_uri"] == data["script"] == "/index.php"
        data = json.loads(request(listen, "/blog/index.php/user%20name?info=2")[2])
        assert data["script"] == "/blog/index.php" and data["path_info"] == "/user name"
        assert Path(data["translated"]).name == "user name"
    strict = replace_once(source, 'preset = "wordpress"', 'try_files = "strict"')
    with gateway(root, strict, listen):
        assert request(listen, "/article/hello")[0] == 404
        assert request(listen)[0] == 200

    custom = replace_once(strict, 'index = "index.php"', 'index = "start.php"')
    with gateway(root, custom, listen):
        data = json.loads(request(listen, "/blog/")[2])
        assert data["script"] == data["document_uri"] == "/blog/start.php"
        assert Path(data["filename"]).parts[-2:] == ("blog", "start.php")
    alternate = root / "fpm"
    (alternate / "blog").mkdir(parents=True)
    (alternate / "blog/index.php").write_text(PHP)
    split_root = replace_once(source, '[vhosts.php]\n', '[vhosts.php]\nfpm_root = "fpm"\n')
    with gateway(root, split_root, listen):
        data = json.loads(request(listen, "/blog/")[2])
        assert data["script"] == "/blog/index.php"
        assert Path(data["filename"]).parts[-3:] == ("fpm", "blog", "index.php")
        assert Path(data["document_root"]).name == "fpm"

    (alternate / "index.php").write_text(PHP)
    for recipe in (source, route, split_root):
        offload_checks(root, recipe, listen)

    cached = source + '''\n[vhosts.cache]
preset = "wordpress"
enabled = true
status_ttls = { "200" = 60 }
max_object_bytes = "64KiB"
[vhosts.cache.memory]
enabled = true
max_size_bytes = "1MiB"
'''
    config = root / "fluxheim.toml"
    config.write_text(cached)
    result = subprocess.run([str(ROOT / "target/debug/fluxheim"), "--config", str(config),
                             "--validate-config"], capture_output=True, timeout=20, check=False)
    assert result.returncode != 0 and b"cache policy" in result.stderr
    cached = replace_once(cached, '[vhosts.cache]\n', '[vhosts.cache]\nlocal_static = true\n')
    with gateway(root, cached, listen):
        # Merely caching static files is not consent to cache a PHP page.
        first = json.loads(request(listen)[2])["counter"]
        second = json.loads(request(listen)[2])["counter"]
        assert second == first + 1

    from smoke_php_cache import cache_checks
    cache_checks(root, source, route, listen)


def main():
    if not __debug__:
        raise SystemExit("smoke requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--external-cgi", action="store_true")
    parser.add_argument("--fixture-fpm", action="store_true", help="use target/php-fixture/php-fpm")
    parser.add_argument("--upload-memory", action="store_true", help="compare peak RSS on Linux")
    args = parser.parse_args()
    if args.upload_memory and not Path("/proc/self/status").is_file():
        raise SystemExit("memory comparison requires Linux /proc")
    if not args.external_cgi and (os.name != "posix" or os.geteuid() == 0):
        raise SystemExit("run as a non-root Unix account with /usr/sbin/php-fpm installed")
    os.umask(0o077)
    # Leave room for the generated FPM socket name on long Unix checkouts.
    # Windows still needs the ACL-protected private fixture.
    fixture = (private_fixture(fixture_parent(False)) if os.name == "nt" else
               tempfile.TemporaryDirectory(prefix="p", dir=ROOT / "target"))
    with fixture as directory:
        root = Path(directory).resolve()
        site = root / "public"
        (site / "downloads").mkdir(parents=True)
        (site / "downloads/daily.txt").write_bytes(b"download")
        (site / "downloads/two words.txt").write_bytes(b"space")
        (site / "downloads/secret.php").write_text(PHP)
        (site / "blog").mkdir(parents=True)
        (site / "news desk").mkdir()
        (site / "news desk/index.php").write_text(PHP)
        (site / "blog/start.php").write_text(PHP)
        (site / "wp-content/uploads").mkdir(parents=True)
        for name in ("index.php", "extra.phtml", "blog/index.php", "wp-content/uploads/payload.php"):
            (site / name).write_text(PHP)
        (site / "style.css").write_bytes(b"body{}")
        (site / "wp-content/uploads/photo.txt").write_bytes(b"public asset")
        (site / ".env").write_text("fixture-not-public")
        listen, fpm = port(), port()
        if args.external_cgi:
            exe = "php-cgi.exe" if os.name == "nt" else "php-cgi"
            cgi = ROOT / "target" / "php-fixture" / exe
            with running([str(cgi), "-n", "-b", f"127.0.0.1:{fpm}"], fpm):
                characterize(root, prepare(EXTERNAL.read_text(), listen, fpm), listen, measure=args.upload_memory)
            print("External PHP FastCGI: methods, body, routing, limits, offload and expiry: ok")
            return
        # Existing host package may not have a service-trusted owner in this dev environment.
        # This private copy is test-only; production must install a trusted executable.
        binary = root / "php-fpm"
        local_fpm = ROOT / "target/php-fixture/php-fpm" if args.fixture_fpm else Path("/usr/sbin/php-fpm")
        shutil.copyfile(local_fpm, binary)
        binary.chmod(0o700)
        fpm_config = root / "fpm.conf"
        fpm_config.write_text(f'''[global]
daemonize = no
error_log = {root}/fpm.log
[fixture]
listen = 127.0.0.1:{fpm}
pm = static
pm.max_children = 2
security.limit_extensions = .php
''')
        with running([str(binary), "-F", "-y", str(fpm_config)], fpm):
            characterize(root, prepare(EXTERNAL.read_text(), listen, fpm), listen, measure=args.upload_memory)
        print("PHP external: execution, static assets, routing, limits, methods, offload and expiry: ok")
        managed = replace_once(MANAGED.read_text(), 'listen = ["127.0.0.1:8080"]',
                               f'listen = ["127.0.0.1:{listen}"]')
        managed = replace_once(managed, 'php_fpm_binary = "/usr/sbin/php-fpm"',
                               f'php_fpm_binary = {json.dumps(str(binary))}')
        managed = replace_once(managed, 'socket_dir = "/run/fluxheim/php"',
                               f'socket_dir = {json.dumps(str(root / "f"))}')
        for manager in ("dynamic", "static", "ondemand"):
            variant = managed
            if manager != "dynamic":
                variant = replace_once(variant, 'process_manager = "dynamic"',
                                       f'process_manager = "{manager}"')
                variant = replace_once(variant,
                                       "start_servers = 2\nmin_spare_servers = 1\nmax_spare_servers = 4\n", "")
            with gateway(root, variant, listen):
                common_checks(listen)
            print(f"PHP managed {manager}: real PHP-FPM execution and routing: ok")
        for name in ("third.php8", "case.PHTML", "wp-content/uploads/payload.phtml"):
            (site / name).write_text(PHP)
        extensions = replace_once(managed, '[vhosts.php]\n',
                                  '[vhosts.php]\nallowed_extensions = ["php", "phtml", "php8"]\n')
        for variant in (extensions, replace_once(extensions, '[vhosts.php]\n', '[vhosts.php]\npath_info = "split"\n')):
            with gateway(root, variant, listen):
                for script in ("/extra.phtml", "/third.php8", "/index.php"):
                    status, _, data = request(listen, script)
                    assert status == 200 and b"<?php" not in data, (script, status)
                    assert json.loads(data)["script"] == script
                for path in ("/case.PHTML", "/wp-content/uploads/payload.phtml"):
                    status, _, data = request(listen, path)
                    assert status == 403 and b"<?php" not in data, (path, status)
                status, _, data = request(listen, "/extra.phtml/section")
                if 'path_info = "split"' in variant:
                    assert status == 200 and json.loads(data)["path_info"] == "/section"
                else:
                    assert status == 403
        print("PHP managed: explicit script suffixes, case, PATH_INFO and upload policy: ok")


if __name__ == "__main__":
    main()
