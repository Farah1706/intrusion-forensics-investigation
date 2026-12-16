"""Inspect unfragmented Ethernet/IPv4 DNS queries in the supplied lab PCAP."""
import csv
import ipaddress
from pathlib import Path
import struct
import sys
from datetime import datetime, timezone


def dns_query(frame):
    if frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return
    ip = frame[14:]
    if ip[0] >> 4 != 4 or int.from_bytes(ip[6:8], "big") & 0x3fff:
        return
    udp = ip[(ip[0] & 15) * 4:]
    source_port, destination_port, length = struct.unpack_from("!HHH", udp)
    if destination_port != 53:
        return
    dns = udp[8:length]
    if len(dns) < 17 or dns[2] & 0x80 or dns[4:6] != b"\x00\x01":
        return
    labels = []
    offset = 12
    while offset < len(dns) and dns[offset]:
        size = dns[offset]
        if size > 63 or offset + 1 + size >= len(dns):
            return
        labels.append(dns[offset+1:offset+1+size].decode("ascii"))
        offset += 1 + size
    if dns[offset+1:offset+5] != b"\x00\x01\x00\x01":
        return
    return str(ipaddress.IPv4Address(ip[12:16])), source_port, ".".join(labels).lower()


def main():
    capture = Path(__file__).with_name("dns-demo.pcap").read_bytes()
    if capture[:4] != bytes.fromhex("d4c3b2a1") or struct.unpack_from("<I", capture, 20)[0] != 1:
        raise ValueError("Expected a little-endian Ethernet PCAP")
    output = csv.writer(sys.stdout, lineterminator="\n")
    output.writerow(["packet", "time_utc", "source", "source_port", "query", "decision"])
    offset = 24
    number = 0
    while offset < len(capture):
        seconds, micros, size, _ = struct.unpack_from("<IIII", capture, offset)
        offset += 16
        frame = capture[offset:offset+size]
        if len(frame) != size:
            raise ValueError("Truncated capture record")
        offset += size
        number += 1
        result = dns_query(frame)
        if result:
            stamp = datetime.fromtimestamp(seconds + micros / 1000000, timezone.utc)
            decision = "alert" if result[2] == "sso-review.example" else "no match"
            output.writerow([number, stamp.isoformat(), *result, decision])


if __name__ == "__main__":
    main()
