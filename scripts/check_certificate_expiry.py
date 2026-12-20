#!/usr/bin/env python3
"""Check the leaf certificate served by one configured TLS endpoint."""

import argparse
import socket
import ssl
import time


def check(host, port, days, ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    minimum = context.minimum_version
    context.minimum_version = minimum if minimum > ssl.TLSVersion.TLSv1_2 else ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=host) as tls:
            expiry = tls.getpeercert().get("notAfter")
    if not expiry:
        raise ValueError("missing certificate expiry")
    return ssl.cert_time_to_seconds(expiry) - time.time() > days * 86400


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="TLS hostname, without scheme or path")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--days", type=int, default=14, help="warning window (default: 14 days)")
    parser.add_argument("--ca-file", help="PEM trust bundle for a private issuer")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535 or not 1 <= args.days <= 365:
        parser.error("port must be 1..65535 and days must be 1..365")
    try:
        healthy = check(args.host, args.port, args.days, args.ca_file)
    except (OSError, ValueError, OverflowError):
        print("CRITICAL: could not connect or verify the served certificate")
        return 2
    if not healthy:
        print(f"WARNING: served certificate expires within {args.days} days")
        return 1
    print(f"OK: served certificate valid for more than {args.days} days")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
