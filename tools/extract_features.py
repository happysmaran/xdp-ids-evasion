"""Turn a pcap into per-packet feature rows, the same rows the kernel classifies.

Usage: python -m tools.extract_features IN.pcap OUT.parquet [--label 0|1]

--label tags every row with one class. It suits captures made in the test
network where a whole pcap is either benign or attack traffic.
"""
import argparse
import ipaddress

import pandas as pd

from pmid.features import FEATURE_NAMES, FlowTable
from pmid.pcap import read_packets


def extract(path):
    table = FlowTable()
    rows = []
    for ts, saddr, daddr, sport, dport, proto, tot_len in read_packets(path):
        key, feats = table.update(ts, saddr, daddr, sport, dport, proto, tot_len)
        rows.append((ts, *key, *feats))
    cols = ["ts", "ip_lo", "ip_hi", "port_lo", "port_hi", "proto", *FEATURE_NAMES]
    df = pd.DataFrame(rows, columns=cols)
    for c in ("ip_lo", "ip_hi"):
        df[c] = df[c].map(lambda v: str(ipaddress.IPv4Address(v)))
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("out")
    ap.add_argument("--label", type=int, choices=[0, 1])
    args = ap.parse_args()

    df = extract(args.pcap)
    if args.label is not None:
        df["label"] = args.label
    if args.out.endswith(".csv"):
        df.to_csv(args.out, index=False)
    else:
        df.to_parquet(args.out, index=False)
    print(f"{len(df)} packets, {df.groupby(['ip_lo','ip_hi','port_lo','port_hi','proto']).ngroups} flows -> {args.out}")


if __name__ == "__main__":
    main()
