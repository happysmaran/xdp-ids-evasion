"""Bit-exact Python replica of the feature arithmetic in bpf/detector.bpf.c.

Training data is built from pcaps with this module, and the kernel classifies
with features it computes itself. Any difference between the two means the
tree is evaluated on inputs it never saw in training, so tools/validate_tap.py
checks this module against the kernel's own tap output.
"""
from dataclasses import dataclass, field

FIXED_POINT_BITS = 16
NUM_FEATURES = 12
FEATURE_NAMES = [
    "sport", "dport", "proto_f", "len", "iat", "dir",
    "mean_len", "mean_iat", "mean_dir", "mad_len", "mad_iat", "mad_dir",
]
TREE_LEAF = -1
U64 = (1 << 64) - 1
IDLE_TIMEOUT_NS = 120 * 1_000_000_000  # must equal IDLE_TIMEOUT_NS in bpf/common.h


@dataclass
class FlowState:
    first_src_ip: int
    first_sport: int
    first_dport: int
    packets: int = 0
    last_ts: int = 0
    sums: list = field(default_factory=lambda: [0, 0, 0])
    sum_dev: list = field(default_factory=lambda: [0, 0, 0])


def flow_key(saddr, daddr, sport, dport, proto):
    """Endpoints sorted so both directions of a conversation share one entry."""
    return (min(saddr, daddr), max(saddr, daddr), min(sport, dport), max(sport, dport), proto)


class FlowTable:
    """Holds per-flow state the way the kernel's LRU map does, minus eviction.

    The kernel map holds 65536 flows; captures with more concurrent flows than
    that will diverge once the kernel starts evicting.
    """

    def __init__(self):
        self.flows = {}

    def prune(self, now_ns):
        """Drop flows idle past the timeout. Their next packet would reset them
        anyway, so this only bounds memory on day-long captures."""
        dead = [k for k, st in self.flows.items() if now_ns - st.last_ts > IDLE_TIMEOUT_NS]
        for k in dead:
            del self.flows[k]
        return len(dead)

    def update(self, ts_ns, saddr, daddr, sport, dport, proto, tot_len):
        """Feed one IPv4 TCP/UDP packet; returns (key, 12 fixed-point features).

        Addresses are host-order integers and ts_ns is a nanosecond timestamp,
        matching what the kernel reads from the packet and bpf_ktime_get_ns().
        """
        key = flow_key(saddr, daddr, sport, dport, proto)
        st = self.flows.get(key)
        if st is None or (st.last_ts and ((ts_ns - st.last_ts) & U64) > IDLE_TIMEOUT_NS):
            st = FlowState(saddr, sport, dport)
            self.flows[key] = st

        st.packets += 1
        iat = (ts_ns - st.last_ts) & U64 if st.last_ts else 0
        st.last_ts = ts_ns

        ln = (tot_len << FIXED_POINT_BITS) & U64
        iat = (iat << FIXED_POINT_BITS) & U64
        d = int(saddr == st.first_src_ip and sport == st.first_sport) << FIXED_POINT_BITS
        cur = (ln, iat, d)

        means = []
        for i in range(3):
            st.sums[i] = (st.sums[i] + cur[i]) & U64
            means.append(st.sums[i] // st.packets)
        for i in range(3):
            st.sum_dev[i] = (st.sum_dev[i] + abs(cur[i] - means[i])) & U64
        mads = [s // st.packets for s in st.sum_dev]

        feats = [
            st.first_sport << FIXED_POINT_BITS,
            st.first_dport << FIXED_POINT_BITS,
            proto << FIXED_POINT_BITS,
            ln, iat, d,
            *means,
            *mads,
        ]
        # The kernel stores these in signed 64-bit slots before comparing.
        feats = [f - (1 << 64) if f >= (1 << 63) else f for f in feats]
        return key, feats


def classify(nodes, feats, max_depth=32):
    """Walk an exported tree exactly as classify() in the XDP program does."""
    node = 0
    for _ in range(max_depth):
        if not 0 <= node < len(nodes):
            return -1
        left, right, feature, threshold, value = nodes[node]
        if left == TREE_LEAF:
            return value
        if not 0 <= feature < NUM_FEATURES:
            return -1
        node = left if feats[feature] <= threshold else right
    return -1
