"""Check that the Python feature replica matches what the kernel computed.

Usage: python -m tools.validate_tap CAPTURE.pcap TAP.csv

Run with the tap enabled while capturing the same traffic on the victim
interface. Packets are matched per flow in arrival order, which holds on a
single-queue veth. Each packet is replayed through the replica using the
kernel's own timestamp, so any mismatch is an arithmetic difference, not clock
skew. Clock skew between capture and kernel timestamps is reported separately,
since training uses capture timestamps.
"""
import argparse
import ipaddress
from collections import defaultdict

import numpy as np
import pandas as pd

from pmid.features import FEATURE_NAMES, FlowTable, flow_key
from pmid.pcap import read_packets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("tap")
    args = ap.parse_args()

    tap = pd.read_csv(args.tap)
    tap["ip_lo"] = tap["ip_lo"].map(lambda s: int(ipaddress.IPv4Address(s)))
    tap["ip_hi"] = tap["ip_hi"].map(lambda s: int(ipaddress.IPv4Address(s)))
    by_flow = defaultdict(list)
    for row in tap.itertuples(index=False):
        by_flow[(row.ip_lo, row.ip_hi, row.port_lo, row.port_hi, row.proto)].append(row)

    table = FlowTable()
    cursor = defaultdict(int)
    checked = mismatched = unmatched = 0
    skews = []
    first_bad = None

    for ts, saddr, daddr, sport, dport, proto, tot_len in read_packets(args.pcap):
        key = flow_key(saddr, daddr, sport, dport, proto)
        i = cursor[key]
        if i >= len(by_flow.get(key, [])):
            unmatched += 1
            continue
        cursor[key] += 1
        k = by_flow[key][i]
        skews.append(ts - k.ts)
        _, feats = table.update(k.ts, saddr, daddr, sport, dport, proto, tot_len)
        kernel = [getattr(k, n) for n in FEATURE_NAMES]
        checked += 1
        if feats != kernel:
            mismatched += 1
            if first_bad is None:
                first_bad = (key, i, feats, kernel)

    print(f"checked {checked} packets, {mismatched} feature mismatches, {unmatched} pcap packets without a tap record")
    if first_bad:
        key, i, ours, theirs = first_bad
        print(f"first mismatch: flow {key} packet {i}")
        for n, a, b in zip(FEATURE_NAMES, ours, theirs):
            if a != b:
                print(f"  {n}: replica {a} kernel {b}")
    if skews:
        s = np.array(skews) - np.median(skews)
        print(f"capture-vs-kernel clock jitter after removing offset: p50 {np.median(np.abs(s)):.0f} ns, "
              f"p99 {np.percentile(np.abs(s), 99):.0f} ns")
    raise SystemExit(1 if mismatched else 0)


if __name__ == "__main__":
    main()
