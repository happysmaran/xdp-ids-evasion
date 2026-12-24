# protect_ml_intrusion_detect

How cheaply can an attacker shape real traffic to evade an ML intrusion detector that runs inside the Linux kernel (eBPF/XDP), and what does a defense buy back?

Prior in-kernel ML IDS work (Bachl et al. 2021; Zhang et al., DSN 2024; Alnattaf & Mahmood 2026) measures accuracy and speed. Alnattaf & Mahmood list experimental evasion and poisoning campaigns as unfinished future work. This project runs that experiment on a small scale.

## Scope

1. **Detector.** A flow-based decision tree using Bachl et al.'s 12 features, rebuilt on libbpf: classification and drops at XDP ingress, outbound packets observed at TC egress so each flow's history covers both directions.
2. **Attack.** Black-box: the attacker can only send traffic and observe whether it gets through. Attack flows (port scan, slowloris, DoS) are reshaped in packet size and timing until they pass. The output is evasion rate against the attack throughput that survives the shaping.
3. **Defense.** One of: retraining with the shaped flows, or restricting the tree to features the attacker cannot change without breaking the attack. Then rerun stage 2.

Out of scope for now: line-rate throughput claims (generic XDP on veth is enough for measuring evasion), the quantized NN from the DSN paper (natural extension), poisoning.

## Environment

Fedora Linux, native kernel. Generic-mode XDP plus a TC egress hook on a veth pair inside network namespaces is all the experiment needs.

```
bash env/setup_fedora.sh     # toolchain + Python venv
sudo bash env/netns.sh up    # attacker/victim namespaces joined by a veth pair
bash bpf/build.sh            # detector.bpf.o + pmid control tool
```

## Workflow

Everything below runs from the project root, as root for `pmid`.

```
# Attach in shadow mode (classifies, never drops)
sudo bpf/pmid attach veth-vic bpf/detector.bpf.o vic

# Capture labeled traffic on the victim interface
sudo ip netns exec vic tcpdump -i veth-vic --time-stamp-precision=nano -w data/benign.pcap
python -m tools.extract_features data/benign.pcap data/benign.parquet --label 0
python -m tools.extract_features data/attack.pcap data/attack.parquet --label 1

# Train, export, upload; the upload goes to the idle slot and then becomes active
python -m tools.train_tree data/model.tree data/benign.parquet data/attack.parquet --max-depth 10
sudo bpf/pmid load-tree data/model.tree

sudo bpf/pmid set enforce 1   # start dropping
sudo bpf/pmid stats
sudo bpf/pmid reset           # clear flow history and counters between runs
sudo bpf/pmid detach veth-vic vic
```

### Checking kernel and Python features agree

Training features come from `pmid/features.py`; the kernel computes its own. A tree is only meaningful if they are identical, so after any change to either side:

```
sudo bpf/pmid set tap 1
sudo bpf/pmid tap data/run.tap.csv &          # kernel's feature vector for every packet
sudo ip netns exec vic tcpdump -i veth-vic --time-stamp-precision=nano -w data/run.pcap &
# ...generate traffic, stop both...
python -m tools.validate_tap data/run.pcap data/run.tap.csv
```

It replays the capture through the replica using the kernel's timestamps and fails on any mismatch. It also reports jitter between capture and kernel clocks, which is the residual train/serve gap in the timing features.

## Layout

- `bpf/detector.bpf.c` — XDP ingress classifier and TC egress observer sharing one flow table
- `bpf/common.h` — map layouts shared with the loader
- `bpf/pmid.c` — attach/detach, tree upload with validation, enforce/tap switches, stats, tap export
- `pmid/features.py` — bit-exact replica of the kernel feature arithmetic and tree walk
- `pmid/pcap.py` — pcap reader keeping integer nanosecond timestamps
- `pmid/cic.py` — maps corrected CIC-IDS2017 flow labels onto packets
- `tools/` — feature extraction (generic and CIC), training/export, kernel-vs-replica validation
- `env/` — toolchain setup and the test network
- `docs/` — prior work and validation results

## Dataset: CIC-IDS2017

Labels come from the corrected release by Liu, Engelen et al. (IEEE CNS 2022), which relabels the original CIC-IDS2017 traffic, fixes CICFlowMeter, and writes timestamps in UTC so they line up with the pcaps. The original CIC CSVs are not used: their labels have documented errors and their timestamps are local time.

Needed per day:

- the original pcap from UNB, e.g. `Wednesday-WorkingHours.pcap` (DoS/slowloris) or `Friday-WorkingHours.pcap` (port scan, DDoS, botnet)
- that day's CSV from `CICIDS2017_improved.zip` at intrusion-detection.distrinet-research.be/CNS2022/Datasets/

Put both under `data/cic/`, then:

```
python -m tools.extract_cic data/cic/Friday-WorkingHours.pcap data/cic/friday.csv data/friday.parquet \
    --classes Portscan --benign-fraction 0.05
python -m tools.train_tree data/model.tree data/friday.parquet --max-depth 10
python -m tools.train_tree data/model_noports.tree data/friday.parquet --exclude sport,dport
```

Each packet takes the label of the corrected flow with the same 5-tuple whose time span contains it. The extractor prints the share of packets that matched a labelled flow and warns below 90%, which is the first thing to check on a new day's files. Flows the authors label "Attempted" (attack connections that carried no malicious payload) are folded into benign by default, as they recommend; `--attempted drop` leaves them out instead. Benign traffic is sampled by whole flow, so every written flow keeps its complete history.

Flow state resets after 120 s of silence in both the kernel and the replica, matching CICFlowMeter's flow timeout so a reused port pair does not inherit hours-old statistics.
