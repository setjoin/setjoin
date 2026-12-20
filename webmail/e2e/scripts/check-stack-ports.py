"""Probe loopback listeners without signalling or connecting to a port owner."""

import argparse
import errno
import re
import socket


def port(text):
    if not re.fullmatch(r"[1-9][0-9]{3,4}", text) or not 1024 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("invalid port (expected decimal 1024-65535)")
    return int(text)


def probe(number, kind):
    protocol = "TCP" if kind == socket.SOCK_STREAM else "UDP"
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, kind) as sock:
                if kind == socket.SOCK_STREAM:
                    # Allow a stopped server's TIME_WAIT, never a live listener.
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((host, number))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (
                errno.EAFNOSUPPORT,
                errno.EADDRNOTAVAIL,
                errno.EPROTONOSUPPORT,
            ):
                continue
            raise SystemExit(
                f"E2E {protocol} {number} unavailable on {host}: {exc}"
            ) from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage", nargs=4, type=port, required=True)
    parser.add_argument("--tcp", nargs="+", type=port, required=True)
    parser.add_argument("--rtc", nargs=2, type=port)
    args = parser.parse_args()
    tcp = args.tcp + args.storage + [n + 10000 for n in args.storage]
    if max(tcp) > 65535:
        parser.error("invalid derived SeaweedFS gRPC port")
    if len(set(tcp)) != len(tcp):
        parser.error("duplicate E2E TCP port")
    if args.rtc and args.rtc[1] - args.rtc[0] != 10:
        parser.error("LiveKit requires exactly 11 UDP ports")
    for n in tcp:
        probe(n, socket.SOCK_STREAM)
    if args.rtc:
        for n in range(args.rtc[0], args.rtc[1] + 1):
            probe(n, socket.SOCK_DGRAM)


if __name__ == "__main__":
    main()
