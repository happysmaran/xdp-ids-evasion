# Validation log

## 2026-11-30 — detector pipeline, kernel 6.18 (Ubuntu clang 18, libbpf 1.3)

Test network: veth pair, victim in its own netns, generic XDP + TC egress on the victim side. Traffic: 40 HTTP requests and 200 UDP datagrams of random size (benign), and a 599-port TCP connect scan (attack).

**Verifier.** Both programs load and attach.

**Kernel vs replica.** 1,878 packets across both captures, both directions: 0 feature mismatches. Capture-vs-kernel clock jitter after removing the constant offset: p50 0.5–1 µs, p99 24–36 µs.

**Enforcement.** A tree trained on these captures dropped all 599 inbound scan SYNs and none of the 680 benign packets.

## 2026-11-30 — idle timeout and CIC labelling

**Idle timeout.** A UDP flow with a 125 s gap restarts at the first packet after the gap (IAT and running means reset) in both the kernel and the replica; 685 packets including normal benign traffic, 0 feature mismatches.

**CIC label mapping.** Tested on traffic captured here with labels written in the corrected dataset's CSV format (UTC, microsecond-truncated timestamps, 60 of 599 scan flows marked "Attempted"). 100% of packets matched a labelled flow. Attempted flows fold into benign by default (800 benign packets = 680 + 120) or are left unlabelled with `--attempted drop` (93.6% matched). Benign sampling at 30% kept 28 of 101 flows, each with every packet.

**Port-free tree in the kernel.** Trained without `sport`/`dport`, the tree splits almost entirely on mean inter-arrival time (importance 0.98). Enforced, it dropped all 599 scan packets but also the first SYN of every benign HTTP connection (41 of 41). The first packet of any TCP flow has zero IAT history, so without ports a benign SYN and a scan SYN are identical. The clients retransmitted and connected about a second later, which is why the benign run shows 720 packets against 680 without enforcement.

## Findings that shaped the design

- **Ingress-only features diverge from training data.** With XDP alone, the kernel saw 441 of 680 benign packets and the direction/length statistics disagreed with the pcap replica from the second packet of the first flow. XDP has no egress hook, so outbound packets are observed at TC egress and update the same flow state.
- **Port features dominate on easy data.** The toy tree is a single split on destination port (≤ 4339 means scan), because benign traffic used ports 8080 and 9999. An attacker evades it by scanning only high ports. Bachl et al.'s feature set includes both ports, so this risk carries into any real dataset.
- **Per-packet verdicts cannot judge a flow's first packet.** Removing ports trades the port evasion for a different cost: every new benign TCP connection loses its first SYN. Waiting for N packets before enforcing fixes that, but a scan is made of one-packet flows and would pass untouched. This tradeoff between benign connection delay and single-packet evasion belongs in the stage 3 results.
- **Timing features carry a train/serve gap.** Training uses capture timestamps and serving uses `bpf_ktime_get_ns()`. The p99 jitter above is small next to typical inter-arrival times, but small-IAT splits in a trained tree should be checked against it.

## Notes on the reference implementation

In Bachl et al.'s public code (github.com/CN-TU/machine-learning-in-ebpf):

- The program is a socket filter on a raw socket, not XDP, and never drops packets.
- The verdict line casts the map-lookup pointer to bool (`(bool) correct_value`), so every packet is marked anomalous regardless of the tree's output.
- Ports are read from the first four bytes after the IP header for every protocol, not only TCP/UDP.
