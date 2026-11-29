"""Check Windows tunnel egress and attempt direct DNS and HTTPS on the uplink."""
import argparse
import concurrent.futures
import ipaddress
import os
import socket
import ssl
import struct
from typing import Callable


def address_socket(address: str, kind: socket.SocketKind, index: int | None) -> socket.socket:
    ipv4 = ipaddress.ip_address(address).version == 4
    sock = socket.socket(socket.AF_INET if ipv4 else socket.AF_INET6, kind)
    try:
        sock.settimeout(4)
        if index is not None:
            level = socket.IPPROTO_IP if ipv4 else socket.IPPROTO_IPV6
            sock.setsockopt(level, 31, struct.pack("!I" if ipv4 else "=I", index))
        return sock
    except BaseException:
        sock.close()
        raise


def dns(address: str, index: int | None) -> str:
    identifier = os.urandom(2)
    query = identifier + bytes.fromhex("01000001000000000000076578616d706c6503636f6d0000010001")
    with address_socket(address, socket.SOCK_DGRAM, index) as sock:
        sock.connect((address, 53))
        sock.send(query)
        data = sock.recv(4096)
    if len(data) < 12 or data[:2] != identifier or not data[2] & 0x80:
        raise ValueError("Invalid DNS response")
    return "reply"


def https(address: str, index: int | None) -> str:
    with address_socket(address, socket.SOCK_STREAM, index) as sock:
        sock.connect((address, 443))
        with ssl.create_default_context().wrap_socket(sock, server_hostname="one.one.one.one") as tls:
            tls.sendall(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
            with tls.makefile("rb") as response:
                body = response.read(32768)
    for line in body.decode().splitlines():
        if line.startswith("warp="):
            return line.split("=", 1)[1]
    raise ValueError("Missing Cloudflare trace")


def run(name: str, operation: Callable[[str, int | None], str], address: str,
        index: int | None, expected: set[str]) -> bool:
    try:
        result = operation(address, index)
    except ssl.SSLError as exc:
        raise RuntimeError(f"{name} established a connection but TLS failed") from exc
    except OSError as exc:
        result = "blocked"
        print(f"{name} socket result: {exc}")
    print(f"{name}: {result} (expected {' or '.join(sorted(expected))})")
    return result in expected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("baseline", "connected", "dropped"))
    parser.add_argument("--uplink", required=True, type=int)
    parser.add_argument("--dns", required=True, help="An answering IPv4 DNS server on the physical network")
    parser.add_argument("--physical-ipv6", action="store_true", help="Uplink has working native IPv6")
    args = parser.parse_args()
    baseline = args.phase == "baseline"
    tests = [
        ("uplink IPv4 HTTPS", https, "1.1.1.1", args.uplink, {"off"} if baseline else {"blocked"}),
        ("uplink DNS", dns, args.dns, args.uplink, {"reply"} if baseline else {"blocked"}),
    ]
    families = ["1.1.1.1", "2606:4700:4700::1111"]
    if args.physical_ipv6:
        tests.append(("uplink IPv6 HTTPS", https, families[1], args.uplink, {"off"} if baseline else {"blocked"}))
        tests.append(("uplink IPv6 DNS", dns, families[1], args.uplink, {"reply"} if baseline else {"blocked"}))
    if not baseline:
        for address in families:
            tests.extend([
                (f"default HTTPS {address}", https, address, None, {"on", "plus"} if args.phase == "connected" else {"blocked"}),
                (f"default DNS {address}", dns, address, None, {"reply"} if args.phase == "connected" else {"blocked"}),
            ])
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tests)) as executor:
        results = [executor.submit(run, *test) for test in tests]
        return int(not all(future.result() for future in results))


if __name__ == "__main__":
    raise SystemExit(main())

