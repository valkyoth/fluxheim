#!/usr/bin/env python3
"""Guard the local guide harness against treating timeouts or success as denial."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import socket
import ssl
import unittest
from unittest.mock import patch

from check_certificate_expiry import check, main as expiry_check
from smoke_tls_examples import rejected, replace_once


class ServedCertificateTests(unittest.TestCase):
    def test_expiry_probe_requires_tls12_without_lowering_stricter_defaults(self):
        for default, expected in [
            (ssl.TLSVersion.MINIMUM_SUPPORTED, ssl.TLSVersion.TLSv1_2),
            (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2),
            (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3),
        ]:
            with (
                self.subTest(default=default),
                patch("check_certificate_expiry.ssl.create_default_context") as factory,
                patch("check_certificate_expiry.socket.create_connection", side_effect=TimeoutError),
            ):
                context = factory.return_value
                context.minimum_version = default
                with self.assertRaises(TimeoutError):
                    check("localhost", 443, 14)
                self.assertEqual(context.minimum_version, expected)

    def test_verified_leaf_threshold_and_untrusted_issuer(self):
        fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures/tls"
        cert = fixtures / "localhost-cert.pem"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, fixtures / "localhost-key.pem")
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            args = ["127.0.0.1", "--port", str(listener.getsockname()[1])]

            def serve():
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    try:
                        with context.wrap_socket(connection, server_side=True):
                            pass
                    except ssl.SSLError:
                        return False
                return True

            # Only the alert clock is shifted; TLS still verifies the actual fixture.
            expiry = ssl.cert_time_to_seconds("May  6 08:56:36 2036 GMT")
            for remaining, expected in [(14 * 86400 + 1, 0), (14 * 86400, 1), (3600, 1)]:
                server = pool.submit(serve)
                with patch("check_certificate_expiry.time.time", return_value=expiry - remaining), redirect_stdout(StringIO()):
                    self.assertEqual(expiry_check([*args, "--ca-file", str(cert)]), expected)
                self.assertTrue(server.result(timeout=5))
            server = pool.submit(serve)
            with redirect_stdout(StringIO()):
                self.assertEqual(expiry_check(args), 2)
            server.result(timeout=5)

    def test_unreachable_is_not_healthy(self):
        with patch("check_certificate_expiry.socket.create_connection", side_effect=TimeoutError), redirect_stdout(StringIO()):
            self.assertEqual(expiry_check(["localhost"]), 2)


class TlsGuideHarnessTests(unittest.TestCase):
    def test_tls_alert_is_expected_denial(self):
        def deny():
            raise ssl.SSLError("fixture alert")
        rejected(deny)

    def test_success_is_not_denial(self):
        with self.assertRaises(AssertionError):
            rejected(lambda: None)

    def test_timeout_is_not_denial(self):
        def stall():
            raise socket.timeout("fixture stalled")
        with self.assertRaises(TimeoutError):
            rejected(stall)

    def test_template_edits_require_exactly_one_occurrence(self):
        for content in ("", "needle needle"):
            with self.assertRaises(ValueError):
                replace_once(content, "needle", "replacement")


if __name__ == "__main__":
    unittest.main()
