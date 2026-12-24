#!/usr/bin/env bash
# Builds the XDP/TC object and the pmid control tool next to their sources.
set -euo pipefail
cd "$(dirname "$0")"

# Debian-family systems keep asm/types.h in an arch-specific directory that
# clang's BPF target does not search; Fedora keeps it in /usr/include/asm.
EXTRA_INC=()
ARCH_INC="/usr/include/$(uname -m)-linux-gnu"
[ -d "$ARCH_INC/asm" ] && EXTRA_INC=(-I"$ARCH_INC")

clang -O2 -g -target bpf -D__BPF__ "${EXTRA_INC[@]}" -Wall -c detector.bpf.c -o detector.bpf.o
gcc -O2 -Wall -Wextra -o pmid pmid.c -lbpf -lelf -lz
echo "built bpf/detector.bpf.o and bpf/pmid"
