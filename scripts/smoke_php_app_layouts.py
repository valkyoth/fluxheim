#!/usr/bin/env python3
"""Real PHP-FPM layout checks, not certification of third-party applications."""
import argparse
import json
import os
from pathlib import Path
import shutil

from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_php_examples import ROOT, PHP, gateway, port, prepare, request, running

EXAMPLE = ROOT / "examples/php/flat-root.toml"


def checks(root, listen, fpm):
    source = prepare(EXAMPLE.read_text(), listen, fpm)
    with gateway(root, source, listen):
        assert request(listen, "/assets/style.css")[2] == b"body{}"
        assert json.loads(request(listen, "/article?x=1")[2])["query"] == "x=1"
        for path in ("/private/secret.php", "/uploads/payload.php", "/%70rivate/secret.php"):
            status, _, body = request(listen, path)
            assert status == 403 and b"<?php" not in body, (path, status)
        for path in ("/private/backup.txt", "/config.bak", "/assets/payload.php", "/.env"):
            status, _, body = request(listen, path)
            assert status in (403, 404) and b"fixture-private" not in body, (path, status)
        # Unpublished asset paths may reach the app fallback, but not the static file.
        status, _, body = request(listen, "/assets/secret.txt")
        assert status in (200, 404) and b"fixture-private" not in body
    print("PHP layout: front controller, exact asset and private-path isolation: ok")

    broad = source + '''
[[vhosts.routes]]
name = "public-uploads"
path_prefix = "/uploads/"
strip_prefix = "/uploads"
[vhosts.routes.web]
root = "app/uploads"
index_files = ["index.php"]
'''
    rewritten = broad.replace('strip_prefix = "/uploads"',
                              'strip_prefix = "/uploads"\nrewrite_prefix = "/uploads"')
    rewritten = rewritten.replace('root = "app/uploads"', 'root = "app"')
    for config in (broad, rewritten):
        with gateway(root, config, listen):
            assert request(listen, "/uploads/photo.txt")[2] == b"public asset"
            for name in ("payload.php", "payload%2ephp", "case.PhP", "draft.php.txt",
                         "backup.bak", "raw.phtml", "archive.zip", "dir/"):
                for method in ("GET", "HEAD"):
                    status, headers, body = request(listen, "/uploads/" + name, method,
                                                    headers={"Range": "bytes=0-4"})
                    assert status == 403 and "etag" not in headers, (name, status)
                    assert b"<?php" not in body and b"fixtu" not in body
                    if method == "HEAD":
                        assert body == b""
    with gateway(root, broad + 'public_extensions = ["zip"]\n', listen):
        assert request(listen, "/uploads/archive.zip")[2] == b"archive"
        assert request(listen, "/uploads/photo.txt")[0] == 403
    with gateway(root, source + '\n[vhosts.web]\nroot="app"\n', listen):
        assert request(listen, "/config.bak")[0] == 403
        assert request(listen, "/uploads/photo.txt")[2] == b"public asset"
    print("PHP layout: explicit, rewritten, fallback, indexes, downloads and HEAD/range: ok")
    blocked = broad + '''
[vhosts.routes.access]
deny = ["0.0.0.0/0", "::/0"]
'''
    with gateway(root, blocked, listen):
        for path in ("/uploads/payload.php", "/uploads/photo.txt"):
            status, _, body = request(listen, path)
            assert status == 403 and b"<?php" not in body
        status, _, body = request(listen, "/%75ploads/payload.php")
        assert status == 400 and b"<?php" not in body
    print("PHP layout: explicit static route ACL denies access before file delivery: ok")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--external-cgi", action="store_true")
    mode.add_argument("--fixture-fpm", action="store_true")
    args = parser.parse_args()
    if not __debug__ or not args.external_cgi and (os.name != "posix" or os.geteuid() == 0):
        raise SystemExit("requires assertions and non-root Unix PHP-FPM or --external-cgi")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        for name in ("app/private", "app/uploads/dir", "public-static/assets"):
            (root / name).mkdir(parents=True)
        (root / "app/index.php").write_text(PHP)
        for name in ("app/private/secret.php", "app/uploads/payload.php", "public-static/assets/payload.php"):
            (root / name).write_text("<?php // fixture-private source\n")
        for name in ("app/private/backup.txt", "app/config.bak", "app/.env", "public-static/assets/secret.txt"):
            (root / name).write_text("fixture-private")
        (root / "public-static/assets/style.css").write_bytes(b"body{}")
        for name in ("case.PhP", "draft.php.txt", "backup.bak", "raw.phtml", "dir/index.php"):
            (root / "app/uploads" / name).write_bytes(b"fixture-private")
        (root / "app/uploads/photo.txt").write_bytes(b"public asset")
        (root / "app/uploads/archive.zip").write_bytes(b"archive")
        listen, fpm = port(), port()
        if args.external_cgi:
            cgi = ROOT / "target/php-fixture" / ("php-cgi.exe" if os.name == "nt" else "php-cgi")
            with running([str(cgi), "-n", "-b", f"127.0.0.1:{fpm}"], fpm):
                checks(root, listen, fpm)
            return
        binary = root / "php-fpm"
        shutil.copyfile(ROOT / "target/php-fixture/php-fpm" if args.fixture_fpm
                        else Path("/usr/sbin/php-fpm"), binary)
        binary.chmod(0o700)
        config = root / "fpm.conf"
        config.write_text(f'''[global]
daemonize = no
error_log = {root}/fpm.log
[fixture]
listen = 127.0.0.1:{fpm}
pm = static
pm.max_children = 2
security.limit_extensions = .php
''')
        with running([str(binary), "-F", "-y", str(config)], fpm):
            checks(root, listen, fpm)


if __name__ == "__main__":
    main()
