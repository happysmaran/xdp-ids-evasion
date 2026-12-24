#!/usr/bin/env bash
# Toolchain and Python environment on Fedora.
set -euo pipefail

sudo dnf install -y clang llvm gcc make libbpf-devel elfutils-libelf-devel \
    zlib-ng-compat-devel kernel-headers bpftool iproute tcpdump hping3 python3-pip

# Without this the kernel refuses to report per-program run time, which the harness reads.
sudo sysctl -w kernel.bpf_stats_enabled=1

# pmid pins its maps here; systemd normally mounts it, but minimal installs may not.
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf

cd "$(dirname "$0")/.."
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

echo "Kernel: $(uname -r)"
CONFIG="/boot/config-$(uname -r)"
if [ -r "$CONFIG" ]; then
    grep -E '^CONFIG_(BPF_SYSCALL|BPF_JIT|NET_CLS_BPF|NET_SCH_INGRESS)=' "$CONFIG"
else
    echo "Could not read $CONFIG; check BPF support manually."
fi
