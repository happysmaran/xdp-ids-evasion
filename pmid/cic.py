"""Map Engelen/Liu et al.'s corrected CIC-IDS2017 flow labels onto packets.

The corrected dataset (CNS 2022, intrusion-detection.distrinet-research.be)
labels CICFlowMeter flows, while the detector classifies packets. Each packet
inherits the label of the labelled flow with the same 5-tuple whose time span
contains it. One 5-tuple can map to several flows, because CICFlowMeter splits
on FIN/RST exchanges and timeouts.

The corrected CSVs use UTC timestamps with microsecond precision, the same
clock as the original pcaps, so no timezone shifting is needed.
"""
import ipaddress
from bisect import bisect_right

import numpy as np
import pandas as pd

from pmid.features import flow_key

USECOLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
           "Flow Duration", "Label", "Attempted Category"]
BENIGN = "BENIGN"
UNMATCHED = -1

# Timestamps are microsecond-rounded and a flow's last packet can land just past
# start + duration after rounding; 1 ms absorbs that without bridging real gaps.
SLACK_NS = 1_000_000


class FlowLabels:
    def __init__(self, csv_paths, attempted="benign"):
        """attempted: 'benign' follows the dataset authors' recommendation of
        folding "- Attempted" flows (attacks that carried no malicious payload)
        into the benign class; 'drop' leaves their packets unlabelled."""
        frames = [pd.read_csv(p, usecols=USECOLS, encoding="cp1252", low_memory=False) for p in csv_paths]
        df = pd.concat(frames, ignore_index=True)
        df = df[df["Protocol"].isin([6, 17])]

        # pandas 3 infers microsecond resolution from these strings, pandas 2
        # nanoseconds; pinning the unit keeps both on the pcap's nanosecond clock.
        ts = pd.to_datetime(df["Timestamp"]).dt.as_unit("ns").astype("int64").to_numpy()
        dur = pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0).astype("int64").to_numpy() * 1000
        attempted_mask = df["Attempted Category"].to_numpy() != -1
        names = df["Label"].astype(str).to_numpy()

        if attempted == "benign":
            names = np.where(attempted_mask, BENIGN, names)
        elif attempted == "drop":
            names = np.where(attempted_mask, "", names)
        else:
            raise ValueError("attempted must be 'benign' or 'drop'")

        src = df["Src IP"].map(lambda s: int(ipaddress.IPv4Address(s))).to_numpy()
        dst = df["Dst IP"].map(lambda s: int(ipaddress.IPv4Address(s))).to_numpy()
        sport = df["Src Port"].astype(int).to_numpy()
        dport = df["Dst Port"].astype(int).to_numpy()
        proto = df["Protocol"].astype(int).to_numpy()

        spans = {}
        for i in range(len(df)):
            key = flow_key(src[i], dst[i], sport[i], dport[i], proto[i])
            spans.setdefault(key, []).append((ts[i], ts[i] + dur[i], names[i]))
        self.index = {}
        for key, rows in spans.items():
            rows.sort()
            self.index[key] = ([r[0] for r in rows], [r[1] for r in rows], [r[2] for r in rows])
        self.class_counts = pd.Series(names).value_counts().to_dict()

    def lookup(self, key, ts_ns):
        """Returns the flow's label string, or None when no labelled flow covers
        this packet (or it belongs to a dropped "Attempted" flow)."""
        entry = self.index.get(key)
        if entry is None:
            return None
        starts, ends, names = entry
        i = bisect_right(starts, ts_ns + SLACK_NS) - 1
        # Spans can overlap when a 5-tuple is reused quickly, so check every span
        # that started recently enough to still be open.
        while i >= 0 and starts[i] >= ts_ns - MAX_FLOW_SPAN_NS:
            if ts_ns <= ends[i] + SLACK_NS:
                return names[i] or None
            i -= 1
        return None


# CICFlowMeter closes any flow after 120 s regardless of activity, so no span
# that started earlier than this can contain the packet.
MAX_FLOW_SPAN_NS = 121 * 1_000_000_000
