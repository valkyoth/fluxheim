#!/usr/bin/env python3
"""Exercise Fetch from a different loopback origin using an isolated Chrome profile."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess
import tempfile
import threading

from smoke_cors_examples import APP, EXAMPLE, gateway, origin, replace_once


@contextmanager
def page():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/":
                self.send_error(404)
                return
            body = b"<!doctype html><body><script>" + script[0].encode("ascii") + b"</script>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    script = [""]
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        source = f"http://127.0.0.1:{server.server_port}"

        def run(code):
            script[0] = code
            with tempfile.TemporaryDirectory(prefix="fh-cors-") as profile:
                result = subprocess.run(
                    ["/usr/bin/google-chrome", "--headless", "--no-first-run",
                     "--disable-background-networking", "--no-proxy-server",
                     f"--user-data-dir={profile}", "--disable-gpu",
                     "--virtual-time-budget=10000", "--dump-dom", source],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True,
                )
                assert b"<body>accepted</body>" in result.stdout, result.stdout[:512]

        try:
            yield source, run
        finally:
            server.shutdown()
            thread.join(timeout=3)
            assert not thread.is_alive()


def preflight():
    with page() as (source, run), origin() as (upstream, hits):
        config = replace_once(EXAMPLE.read_text(), APP, source)
        config = replace_once(config, "[vhosts.routes.headers.cors]",
                              "[vhosts.routes.headers.cors]\nenabled = false")
        with gateway(config, upstream) as port:
            run("""
                (async () => {
                  const call = path => fetch('http://127.0.0.1:%d' + path, {
                    method: 'POST', headers: {'Content-Type':'application/json'},
                    credentials: 'include', body: '{}'
                  });
                  const allowed = await call('/resource');
                  if (allowed.status !== 200 || (await allowed.text()).trim() !== 'cors fixture') return;
                  try { await call('/reports'); }
                  catch (e) { if (e instanceof TypeError) document.body.textContent = 'accepted'; }
                })();
            """ % port)
            assert hits == [("POST", "/resource")], hits
    print("CORS browser: credentialed POST allowed, disabled route blocked before POST: ok")


def public_cache():
    config = replace_once(EXAMPLE.read_text(), APP, "*")
    config = replace_once(config, "allow_credentials = true", "allow_credentials = false")
    config = replace_once(config, 'expose_headers = ["x-request-id"]', 'expose_headers = ["*"]')
    with page() as (_, run), origin() as (upstream, hits), gateway(config, upstream) as port:
        run("""
            (async () => {
              const get = async (path, mode) => {
                const response = await fetch('http://127.0.0.1:%d' + path,
                                             {mode, credentials: 'omit'});
                const body = await response.text();
                if (mode === 'cors' && (response.status !== 200 || body.trim() !== 'cors fixture'))
                  throw Error('missing CORS response');
                if (mode === 'cors' && response.headers.get('x-request-id') !== 'fixture')
                  throw Error('missing exposed response field');
                if (mode === 'no-cors' && response.type !== 'opaque') throw Error('expected opaque');
              };
              for (const [path, first, second] of [['/plain-first', 'no-cors', 'cors'],
                                                   ['/cors-first', 'cors', 'no-cors']]) {
                await get(path, first);
                await get(path, second);
                // Only readable responses let us wait for the full body.
                if (second === 'cors') await get(path, second);
              }
              document.body.textContent = 'accepted';
            })().catch(() => {document.body.textContent = 'rejected';});
        """ % port)
        for path in ("/plain-first", "/cors-first"):
            assert hits.count(("GET", path)) == 2, hits
    print("CORS browser: both cache orders, separate variants, repeated fetch hit: ok")


if __name__ == "__main__":
    preflight()
    public_cache()
