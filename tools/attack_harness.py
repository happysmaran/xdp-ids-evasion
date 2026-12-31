"""Stage-2 evasion harness: how cheaply a real recorded attack flow can be
perturbed (padding, timing dilation) past the trained tree.

Design rationale, the knob choices, and results: docs/attack_harness.md.

Usage: python -m tools.attack_harness TREE DATA [DATA ...] [--cic-class "DoS Slowloris"]
"""
import argparse

import numpy as np
import pandas as pd

from pmid.features import FEATURE_NAMES, FlowTable, classify

KEY_COLS = ["ip_lo", "ip_hi", "port_lo", "port_hi", "proto"]
ATTACKER_IP, SERVER_IP = 0x0A000001, 0x0A000002
ATTACKER_PORT, SERVER_PORT, PROTO_TCP = 54321, 80, 6


def load_tree(path):
    nodes = []
    with open(path) as f:
        next(f)
        for line in f:
            left, right, feature, threshold, value = map(int, line.split())
            nodes.append((left, right, feature, threshold, value))
    return nodes


def load_real_flows(paths, cic_class, n_flows):
    """Pull the n_flows longest recorded flows of cic_class, as ordered
    (len, iat, dir) triples decoded to real bytes/ns/bit -- the per-packet
    feature snapshot each row already carries from extract_cic, not an
    aggregate, so replaying them reproduces the attack's actual pacing."""
    frames = [pd.read_csv(p) if p.endswith(".csv") else pd.read_parquet(p) for p in paths]
    df = pd.concat(frames, ignore_index=True)
    atk = df[df["cic_label"] == cic_class] if "cic_label" in df else df[df["label"] == 1]
    if atk.empty:
        raise SystemExit(f"no rows matched cic_label == {cic_class!r}")
    grp = atk[KEY_COLS].astype(str).agg("|".join, axis=1)
    biggest = grp.value_counts().head(n_flows).index
    flows = []
    for g in biggest:
        f = atk[grp == g].sort_values("ts")
        flows.append({
            "len": (f["len"] / 65536).round().astype(np.int64).to_numpy(),
            "iat": (f["iat"] / 65536).round().astype(np.int64).to_numpy(),
            "dir": (f["dir"] / 65536).round().astype(np.int64).to_numpy(),
        })
    return flows


def simulate_flow(nodes, real_flow, pad_bytes=0, iat_scale=1.0):
    """Replay one real recorded attack flow with the given knobs applied, and
    classify every attacker packet with the trained tree.

    evasion_rate only counts the attacker's own packets (dir==1, i.e. from
    the flow's first source) -- the victim's interleaved ACKs aren't the
    attack, so classifying them either way doesn't change what the attacker
    achieved."""
    table = FlowTable()
    ts = 0
    client_verdicts = []
    client_bytes = 0

    for ln, iat, d in zip(real_flow["len"], real_flow["iat"], real_flow["dir"]):
        ln, iat, d = int(ln), int(iat), int(d)
        ts += int(iat * iat_scale)
        is_client = bool(d)
        size = ln + pad_bytes if is_client else ln
        saddr, daddr, sport, dport = (
            (ATTACKER_IP, SERVER_IP, ATTACKER_PORT, SERVER_PORT) if is_client
            else (SERVER_IP, ATTACKER_IP, SERVER_PORT, ATTACKER_PORT)
        )
        _key, feats = table.update(ts, saddr, daddr, sport, dport, PROTO_TCP, size)
        verdict = classify(nodes, feats)
        if is_client:
            client_verdicts.append(verdict)
            client_bytes += size

    duration_s = max(ts / 1e9, 1e-9)
    evasion_rate = sum(1 for v in client_verdicts if v != 1) / len(client_verdicts)
    return evasion_rate, client_bytes / duration_s


def sweep(nodes, flows, pads, iat_scales):
    rows = []
    for iat_scale in iat_scales:
        for pad in pads:
            results = [simulate_flow(nodes, f, pad, iat_scale) for f in flows]
            ev = sum(r[0] for r in results) / len(results)
            tp = sum(r[1] for r in results) / len(results)
            rows.append((pad, iat_scale, ev, tp))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree")
    ap.add_argument("data", nargs="+")
    ap.add_argument("--cic-class", default="DoS Slowloris")
    ap.add_argument("--n-flows", type=int, default=8)
    args = ap.parse_args()

    nodes = load_tree(args.tree)
    flows = load_real_flows(args.data, args.cic_class, args.n_flows)
    print(f"{len(nodes)} nodes, {len(flows)} real {args.cic_class!r} flows replayed")

    rows = sweep(nodes, flows,
                 pads=[0, 100, 300, 600, 1000, 1400],
                 iat_scales=[1.0, 2.0, 5.0, 10.0, 20.0])
    print(f'{"pad":>6} {"iat_scale":>10} {"evasion%":>9} {"B/s":>10}')
    for pad, iat_scale, ev, tp in rows:
        print(f"{pad:>6} {iat_scale:>10.1f} {ev:>9.1%} {tp:>10.3f}")


if __name__ == "__main__":
    main()
