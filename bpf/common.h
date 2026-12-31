/* Layouts shared by the XDP program and the userspace loader, so map entries
 * written by one are read identically by the other. */
#ifndef PMID_COMMON_H
#define PMID_COMMON_H

#include <linux/types.h>

/* Bachl et al.'s feature set, kept so results stay comparable to their paper. */
#define NUM_FEATURES 12
#define FIXED_POINT_BITS 16

/* Two tree slots let a new tree be written while the old one keeps serving,
 * then swapped in with a single config write. */
#define MAX_NODES 4096
#define NUM_SLOTS 2
#define MAX_DEPTH 32

/* A 5-tuple that goes quiet this long starts a fresh flow, matching
 * CICFlowMeter's 120 s flow timeout so kernel flows line up with the labelled
 * CIC-IDS2017 flows. Without it, a port pair reused hours later would inherit
 * stale averages and a multi-hour inter-arrival time. */
#define IDLE_TIMEOUT_NS (120ULL * 1000000000ULL)

#define TREE_LEAF (-1)

enum feature_index {
    F_SPORT = 0,
    F_DPORT,
    F_PROTO,
    F_LEN,
    F_IAT,
    F_DIR,
    F_MEAN_LEN,
    F_MEAN_IAT,
    F_MEAN_DIR,
    F_MAD_LEN,
    F_MAD_IAT,
    F_MAD_DIR,
};

/* Endpoints are sorted so both directions of a conversation share one entry. */
struct flow_key {
    __u32 ip_lo;
    __u32 ip_hi;
    __u16 port_lo;
    __u16 port_hi;
    __u8 proto;
    __u8 pad[3];
};

struct flow_state {
    __u64 packets;
    __u64 last_ts;
    __u64 sum[3];      /* len, iat, dir */
    __u64 sum_dev[3];  /* running mean absolute deviation, as in Bachl et al. */
    __u32 first_src_ip;
    __u16 first_sport;
    __u16 first_dport;
    /* Consecutive malicious verdicts seen so far, reset to 0 by any benign
     * verdict. A first-packet-of-flow feature vector is statistically
     * degenerate (mean/MAD collapse to the single sample), which measurably
     * costs precision: a short run of this counter, not a single packet's
     * verdict, is what detect() enforces on -- see config.hysteresis. Caps at
     * 255, which no experiment here comes close to reaching. */
    __u8 strikes;
    __u8 pad[7];
};

struct tree_node {
    __s32 left;
    __s32 right;
    __s32 feature;
    __s32 value;       /* predicted class at leaves; 1 = malicious */
    __s64 threshold;   /* fixed-point, compared with <= like scikit-learn */
};

struct config {
    __u32 active_slot;
    __u32 enforce;     /* 0 = shadow mode: classify and count but never drop */
    __u32 tap;         /* 1 = emit every feature vector for train/serve checks */
    /* Consecutive malicious verdicts (flow_state.strikes) required before
     * detect() will drop a packet. 0 behaves as 1, so an experiment that never
     * sets this gets today's per-packet behavior unchanged. */
    __u32 hysteresis;
};

enum stat_index {
    S_PACKETS = 0,
    S_CLASSIFIED,
    S_MALICIOUS,
    S_DROPPED,
    S_NEW_FLOWS,
    S_TAP_LOST,
    S_COUNT,
};

struct tap_record {
    struct flow_key key;
    __u64 ts;
    __s64 features[NUM_FEATURES];
    __s32 verdict;
    __u32 ingress;     /* 1 = seen at XDP, 0 = seen at TC egress */
};

#endif
