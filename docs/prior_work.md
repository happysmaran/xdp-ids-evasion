# Prior work

## In-kernel ML intrusion detection

- **Bachl, Fabini, Zseby — "A flow-based IDS using Machine Learning in eBPF" (arXiv 2102.09980, 2021).** Decision tree in eBPF, per-packet verdict using full flow context, fixed-point arithmetic. Code: github.com/CN-TU/machine-learning-in-ebpf (BCC, Python 3.7, kernel 5.3+). The tree is trained with the `decision_tree` branch of CN-TU/adversarial-recurrent-ids.
- **Zhang et al. — "Real-Time Intrusion Detection and Prevention with Neural Network in Kernel using eBPF" (DSN 2024).** Quantized NN in eBPF, works around the instruction limit, lock-free parameter hot updates. Code: github.com/IntelligentDDS/NN-eBPF (C, no README).
- **Hara et al., NAIST (2023–2026).** Fixed-point NN and DT in XDP, comparison against AF_XDP userspace, quantized autoencoders for unsupervised in-kernel IDS, uBPF over AF_XDP/DPDK.
- **Isolation forest NIDS with eBPF/XDP (arXiv 2609.12605, 2026; Chalmers thesis).** Unsupervised detector, online-updated delivery.
- **Kostopoulos et al. — eIDPS (IEEE CSR 2025).** Packet-level vs flow-level eBPF IDPS on CIC-IDS2017.
- **SkimXDP (github.com/Koukyosyumei/SkimXDP).** Compiles pickled scikit-learn models into XDP filters.

## Closest to this project

- **Alnattaf & Mahmood — hybrid eBPF/ML IDS (J. King Saud Univ. CIS, 2026).** Threat model names mimicry, feature-space perturbations, poisoning, and slow drift. Defenses are argued conceptually; a crafted evasion/poisoning campaign is listed as future work. White-box attacks are out of their scope.
- **Hartl, Bachl et al. — adversarial attacks on RNN flow classifiers (userspace).** Adversarial flows built by changing packet sizes and inter-arrival times. Worth reading for the attack method; it targets a userspace model, not a deployed in-kernel one.

## Gaps this project uses

- No measured evasion study against a deployed in-kernel detector driven by real shaped traffic.
- No work found on integrity of model weight maps in an XDP IDS (possible extension).
