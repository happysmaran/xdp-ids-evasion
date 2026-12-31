// SPDX-License-Identifier: GPL-2.0
/* Flow-based decision-tree intrusion detector: classifies and drops at the XDP
 * ingress hook, and observes outbound packets at TC egress.
 *
 * Feature definitions follow Bachl et al. (arXiv 2102.09980) so results can be
 * compared with theirs. pmid/features.py reproduces this arithmetic exactly;
 * the tap ring buffer exists to check that the two never drift apart, since
 * a tree trained on slightly different features would make every evasion
 * result meaningless. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_state);
} flows SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_NODES * NUM_SLOTS);
    __type(key, __u32);
    __type(value, struct tree_node);
} tree SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, S_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} tap SEC(".maps");

static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        (*v)++;
}

static __always_inline __u64 absdiff(__u64 a, __u64 b)
{
    return a > b ? a - b : b - a;
}

/* Returns the predicted class, or -1 when the tree is empty or malformed so a
 * bad tree upload fails open instead of dropping traffic. */
static __always_inline int classify(__u32 slot, const __s64 *feat)
{
    __s32 node = 0;

    for (int depth = 0; depth < MAX_DEPTH; depth++) {
        if (node < 0 || node >= MAX_NODES)
            return -1;
        __u32 idx = slot * MAX_NODES + (__u32)node;
        struct tree_node *n = bpf_map_lookup_elem(&tree, &idx);
        if (!n)
            return -1;
        if (n->left == TREE_LEAF)
            return n->value;
        __u32 f = (__u32)n->feature;
        if (f >= NUM_FEATURES)
            return -1;
        node = feat[f] <= n->threshold ? n->left : n->right;
    }
    return -1;
}

/* Shared by both hooks so ingress and egress packets update one flow history,
 * matching the two-way view of a packet capture that training data comes from.
 * Returns the raw per-packet verdict (1 malicious, 0 benign, -1 no verdict) or
 * -2 when the packet is not IPv4 TCP/UDP; this is what the tap records and
 * what validate_tap.py compares against the Python replica, so it is always
 * the tree's direct output, never adjusted for hysteresis.
 *
 * When ready is non-NULL, it is set to whether this flow has now strung
 * together enough consecutive malicious verdicts to be worth enforcing on
 * (see config.hysteresis). A single packet's verdict is a weak signal right
 * at the start of a flow, where the running mean/MAD features are still
 * degenerate (n=1): measured on CIC-IDS2017 Wednesday, first-packet rows are
 * 0.3% of traffic but ~79% of false positives. Requiring a short run instead
 * of one packet trades a few points of detection recall for a large drop in
 * false drops of ordinary new connections. */
static __always_inline int process(void *data, void *data_end, __u32 ingress, int *ready)
{
    __u32 zero = 0;

    bump(S_PACKETS);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
        return -2;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end || ip->ihl < 5)
        return -2;

    __u16 sport = 0, dport = 0;
    void *l4 = (void *)ip + ip->ihl * 4;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *th = l4;
        if ((void *)(th + 1) > data_end)
            return -2;
        sport = bpf_ntohs(th->source);
        dport = bpf_ntohs(th->dest);
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *uh = l4;
        if ((void *)(uh + 1) > data_end)
            return -2;
        sport = bpf_ntohs(uh->source);
        dport = bpf_ntohs(uh->dest);
    } else {
        /* Bachl et al. read ports from any protocol's payload; restricting to
         * TCP/UDP avoids training on bytes that are not ports. */
        return -2;
    }

    __u32 saddr = bpf_ntohl(ip->saddr);
    __u32 daddr = bpf_ntohl(ip->daddr);
    __u64 now = bpf_ktime_get_ns();

    struct flow_key key = {};
    key.proto = ip->protocol;
    key.ip_lo = saddr < daddr ? saddr : daddr;
    key.ip_hi = saddr < daddr ? daddr : saddr;
    key.port_lo = sport < dport ? sport : dport;
    key.port_hi = sport < dport ? dport : sport;

    struct flow_state *st = bpf_map_lookup_elem(&flows, &key);
    if (!st) {
        struct flow_state init = {};
        init.first_src_ip = saddr;
        init.first_sport = sport;
        init.first_dport = dport;
        bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST);
        st = bpf_map_lookup_elem(&flows, &key);
        if (!st)
            return -1;
        bump(S_NEW_FLOWS);
    }

    /* Updates are not atomic across CPUs. Two CPUs only share a flow when RSS
     * splits it or ingress and egress run concurrently, which the low-rate
     * veth experiments do not produce. */
    if (st->last_ts && now - st->last_ts > IDLE_TIMEOUT_NS) {
        __builtin_memset(st, 0, sizeof(*st));
        st->first_src_ip = saddr;
        st->first_sport = sport;
        st->first_dport = dport;
        bump(S_NEW_FLOWS);
    }

    st->packets++;
    __u64 iat = st->last_ts ? now - st->last_ts : 0;
    st->last_ts = now;

    __u64 len = (__u64)bpf_ntohs(ip->tot_len) << FIXED_POINT_BITS;
    iat <<= FIXED_POINT_BITS;
    __u64 dir = (__u64)(saddr == st->first_src_ip && sport == st->first_sport) << FIXED_POINT_BITS;

    st->sum[0] += len;
    st->sum[1] += iat;
    st->sum[2] += dir;
    __u64 mean_len = st->sum[0] / st->packets;
    __u64 mean_iat = st->sum[1] / st->packets;
    __u64 mean_dir = st->sum[2] / st->packets;

    st->sum_dev[0] += absdiff(len, mean_len);
    st->sum_dev[1] += absdiff(iat, mean_iat);
    st->sum_dev[2] += absdiff(dir, mean_dir);

    __s64 feat[NUM_FEATURES];
    feat[F_SPORT] = (__s64)st->first_sport << FIXED_POINT_BITS;
    feat[F_DPORT] = (__s64)st->first_dport << FIXED_POINT_BITS;
    feat[F_PROTO] = (__s64)key.proto << FIXED_POINT_BITS;
    feat[F_LEN] = len;
    feat[F_IAT] = iat;
    feat[F_DIR] = dir;
    feat[F_MEAN_LEN] = mean_len;
    feat[F_MEAN_IAT] = mean_iat;
    feat[F_MEAN_DIR] = mean_dir;
    feat[F_MAD_LEN] = st->sum_dev[0] / st->packets;
    feat[F_MAD_IAT] = st->sum_dev[1] / st->packets;
    feat[F_MAD_DIR] = st->sum_dev[2] / st->packets;

    struct config *c = bpf_map_lookup_elem(&cfg, &zero);
    if (!c)
        return -1;

    int verdict = classify(c->active_slot & 1, feat);
    if (verdict >= 0)
        bump(S_CLASSIFIED);
    if (verdict == 1) {
        bump(S_MALICIOUS);
        if (st->strikes < 255)
            st->strikes++;
    } else if (verdict == 0) {
        st->strikes = 0;
    }
    /* verdict == -1 (malformed/empty tree): no information this packet: leave
     * strikes as they were rather than letting a tree-upload glitch either
     * reset real progress or build toward one on its own. */

    if (ready) {
        __u32 need = c->hysteresis ? c->hysteresis : 1;
        *ready = st->strikes >= need;
    }

    if (c->tap) {
        struct tap_record *r = bpf_ringbuf_reserve(&tap, sizeof(*r), 0);
        if (r) {
            r->key = key;
            r->ts = now;
            __builtin_memcpy(r->features, feat, sizeof(feat));
            r->verdict = verdict;
            r->ingress = ingress;
            bpf_ringbuf_submit(r, 0);
        } else {
            bump(S_TAP_LOST);
        }
    }
    return verdict;
}

static __always_inline int enforcing(void)
{
    __u32 zero = 0;
    struct config *c = bpf_map_lookup_elem(&cfg, &zero);
    return c && c->enforce;
}

/* Only inbound packets are dropped: the attacker controls what arrives, and
 * dropping the victim's own replies would just look like a broken host. */
SEC("xdp")
int detect(struct xdp_md *ctx)
{
    int ready = 0;
    process((void *)(long)ctx->data, (void *)(long)ctx->data_end, 1, &ready);
    if (ready && enforcing()) {
        bump(S_DROPPED);
        return XDP_DROP;
    }
    return XDP_PASS;
}

/* XDP has no egress hook, so outbound packets are observed at TC instead.
 * Egress never drops, so it has no use for the hysteresis-ready flag. */
SEC("tc")
int observe_egress(struct __sk_buff *skb)
{
    process((void *)(long)skb->data, (void *)(long)skb->data_end, 0, NULL);
    return 0; /* TC_ACT_OK */
}
