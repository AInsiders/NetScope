"""Rebuild the tiny offline exercise. Only writes a PCAP. No network access."""

from ipaddress import ip_address
from pathlib import Path
from struct import pack, unpack

output = Path(__file__).resolve().parents[1] / "examples" / "offline.pcap"
local = "192.0.2.25"
resolver = "192.0.2.53"
records = []


def checksum(data):
    padded = data + (b"\0" if len(data) % 2 else b"")
    n = sum(unpack("!%dH" % (len(padded) // 2), padded))
    while n >> 16:
        n = (n >> 16) + (n & 65535)
    return (~n) & 65535


def packet(src, dst, sport, dport, data, second, microseconds=0):
    ips = ip_address(src).packed + ip_address(dst).packed
    size = len(data) + 8
    ports = pack("!HHH", sport, dport, size)
    pseudo = ips + pack("!HH", 17, size)
    udp = ports + pack("!H", checksum(pseudo + ports + b"\0\0" + data) or 65535) + data
    if len(ips) == 8:
        proto = 0x0800
        header = (
            pack(
                "!BBHHHBBH", 0x45, 0, 20 + size, 1000 + len(records), 0x4000, 64, 17, 0
            )
            + ips
        )
        header = header[:10] + pack("!H", checksum(header)) + ips
    else:
        proto = 0x86DD
        header = pack("!IHBB", 0x60000000, size, 17, 64) + ips
    frame = bytes.fromhex("020000000002020000000001") + pack("!H", proto) + header + udp
    records.append(
        pack("<IIII", 1768478400 + second, microseconds, len(frame), len(frame)) + frame
    )


def query(host, n):
    labels = (
        b"".join(bytes([len(v)]) + v.encode("ascii") for v in host.split(".")) + b"\0"
    )
    question = labels + pack("!HH", 1, 1)
    query = pack("!6H", 1000 + n, 0x100, 1, 0, 0, 0) + question
    answer = (
        pack("!6H", 1000 + n, 0x8180, 1, 1, 0, 0)
        + question
        + pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
        + ip_address("198.51.100.10").packed
    )
    packet(local, resolver, 55000 + n, 53, query, n)
    packet(resolver, local, 53, 55000 + n, answer, n, 10000)


for i in range(40):
    query("docs.example.com", i)
query("safe-check.example", 40)
query("verify-account-login.example", 41)
packet("2001:db8::25", "2001:db8::53", 52000, 123, b"\x23" + bytes(47), 42)
packet("2001:db8::53", "2001:db8::25", 123, 52000, b"\x24" + bytes(47), 42, 14000)
output.write_bytes(
    pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(records)
)
print(len(records), "synthetic records in", output)
