"""Minimal pcap reader that keeps nanosecond timestamps as integers.

dpkt and scapy hand back float timestamps, which at current epoch values only
resolve to about 0.2 microseconds; inter-arrival features are compared against
kernel nanosecond clocks, so the rounding would show up as spurious mismatches.
Packet parsing is still done with dpkt.
"""
import struct

import dpkt

MAGIC_USEC = 0xA1B2C3D4
MAGIC_NSEC = 0xA1B23C4D
LINKTYPE_ETHERNET = 1


def read_packets(path):
    """Yield (ts_ns, saddr, daddr, sport, dport, proto, tot_len) for IPv4 TCP/UDP."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            return
        for endian in ("<", ">"):
            magic, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", header)
            if magic in (MAGIC_USEC, MAGIC_NSEC):
                break
        else:
            raise ValueError(f"{path}: not a classic pcap file (pcapng is not supported)")
        if linktype != LINKTYPE_ETHERNET:
            raise ValueError(f"{path}: link type {linktype}, expected Ethernet")
        scale = 1 if magic == MAGIC_NSEC else 1000
        rec = struct.Struct(endian + "IIII")

        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, caplen, _ = rec.unpack(h)
            buf = f.read(caplen)
            ts_ns = sec * 1_000_000_000 + frac * scale
            parsed = _parse(buf)
            if parsed:
                yield (ts_ns, *parsed)


def _parse(buf):
    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except (dpkt.UnpackError, dpkt.NeedData):
        return None
    ip = eth.data
    if not isinstance(ip, dpkt.ip.IP):
        return None
    l4 = ip.data
    if not isinstance(l4, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        return None
    saddr = int.from_bytes(ip.src, "big")
    daddr = int.from_bytes(ip.dst, "big")
    return saddr, daddr, l4.sport, l4.dport, ip.p, ip.len
