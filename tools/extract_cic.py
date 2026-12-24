"""Build labelled per-packet training rows from a CIC-IDS2017 day.

Usage:
  python -m tools.extract_cic PCAP LABELS_CSV OUT.parquet
      [--benign-fraction 0.05] [--classes "Portscan,DoS Slowloris"] [--attempted benign|drop]

Every packet updates flow state, so features are correct regardless of
sampling; sampling only decides which rows are written. Benign traffic is
sampled by whole flow (a hash of the 5-tuple), because rows from half a flow
would teach the tree a history that never occurs in full.

Rows whose packet matches no labelled flow are counted and skipped rather than
guessed, and the match rate is printed so a timestamp or format mismatch shows
up immediately instead of as a quietly mislabelled dataset.
"""
import argparse
import ipaddress
import time
import zlib
from collections import Counter

import pyarrow as pa
import pyarrow.parquet as pq

from pmid.cic import BENIGN, FlowLabels
from pmid.features import FEATURE_NAMES, FlowTable
from pmid.pcap import read_packets

CHUNK = 500_000
PRUNE_EVERY = 1_000_000

SCHEMA = pa.schema(
    [("ts", pa.int64()), ("ip_lo", pa.string()), ("ip_hi", pa.string()),
     ("port_lo", pa.int32()), ("port_hi", pa.int32()), ("proto", pa.int8())]
    + [(n, pa.int64()) for n in FEATURE_NAMES]
    + [("cic_label", pa.string()), ("label", pa.int8())]
)


def keep_benign(key, fraction):
    if fraction >= 1:
        return True
    h = zlib.crc32(repr(key).encode()) / 0xFFFFFFFF
    return h < fraction


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("labels", nargs="+", help="corrected CIC-IDS2017 CSV(s) for this day")
    ap.add_argument("out")
    ap.add_argument("--benign-fraction", type=float, default=0.05)
    ap.add_argument("--classes", help="comma-separated attack labels to keep; others are skipped")
    ap.add_argument("--attempted", choices=["benign", "drop"], default="benign")
    args = ap.parse_args()

    t0 = time.time()
    labels = FlowLabels(args.labels, attempted=args.attempted)
    print(f"loaded {sum(len(v[0]) for v in labels.index.values())} TCP/UDP flows "
          f"({len(labels.index)} distinct 5-tuples) in {time.time() - t0:.0f}s")
    print("flow labels:", labels.class_counts)
    wanted = set(c.strip() for c in args.classes.split(",")) if args.classes else None

    table = FlowTable()
    writer = pq.ParquetWriter(args.out, SCHEMA)
    buf = {f.name: [] for f in SCHEMA}
    seen = Counter()
    written = Counter()
    n = 0

    def flush():
        if buf["ts"]:
            writer.write_table(pa.table(buf, schema=SCHEMA))
            for v in buf.values():
                v.clear()

    t0 = time.time()
    for ts, saddr, daddr, sport, dport, proto, tot_len in read_packets(args.pcap):
        n += 1
        key, feats = table.update(ts, saddr, daddr, sport, dport, proto, tot_len)
        name = labels.lookup(key, ts)
        seen[name or "<unmatched>"] += 1

        if name is None:
            pass
        elif name == BENIGN:
            if keep_benign(key, args.benign_fraction):
                written[name] += 1
                _append(buf, ts, key, feats, name, 0)
        elif wanted is None or name in wanted:
            written[name] += 1
            _append(buf, ts, key, feats, name, 1)

        if len(buf["ts"]) >= CHUNK:
            flush()
        if n % PRUNE_EVERY == 0:
            table.prune(ts)
            print(f"  {n:,} packets, {n / (time.time() - t0):,.0f}/s, {len(table.flows):,} live flows", flush=True)

    flush()
    writer.close()

    matched = n - seen["<unmatched>"]
    rate = matched / max(n, 1)
    print(f"\n{n:,} TCP/UDP packets, {rate:.2%} matched a labelled flow")
    if rate < 0.9:
        print("WARNING: low match rate. Check that the CSV is the corrected (CNS 2022) "
              "version for this same day's pcap; the original CIC CSVs use local time.")
    print("packets seen per label:", dict(seen.most_common()))
    print("rows written per label:", dict(written.most_common()))
    print(f"-> {args.out} in {time.time() - t0:.0f}s")


def _append(buf, ts, key, feats, name, label):
    buf["ts"].append(ts)
    buf["ip_lo"].append(str(ipaddress.IPv4Address(key[0])))
    buf["ip_hi"].append(str(ipaddress.IPv4Address(key[1])))
    buf["port_lo"].append(key[2])
    buf["port_hi"].append(key[3])
    buf["proto"].append(key[4])
    for n, v in zip(FEATURE_NAMES, feats):
        buf[n].append(v)
    buf["cic_label"].append(name)
    buf["label"].append(label)


if __name__ == "__main__":
    main()
