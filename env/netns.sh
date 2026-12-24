#!/usr/bin/env bash
# Two namespaces joined by a veth pair: the attacker sends shaped flows, the
# victim's interface carries the XDP detector. Keeping both off the host stack
# means dropped or replayed traffic never touches WSL's own networking.
set -euo pipefail

ATK=atk
VIC=vic
ATK_IF=veth-atk
VIC_IF=veth-vic

up() {
    ip netns add "$ATK"
    ip netns add "$VIC"
    ip link add "$ATK_IF" type veth peer name "$VIC_IF"
    ip link set "$ATK_IF" netns "$ATK"
    ip link set "$VIC_IF" netns "$VIC"
    ip -n "$ATK" addr add 10.10.0.1/24 dev "$ATK_IF"
    ip -n "$VIC" addr add 10.10.0.2/24 dev "$VIC_IF"
    ip -n "$ATK" link set "$ATK_IF" up
    ip -n "$VIC" link set "$VIC_IF" up
    ip -n "$ATK" link set lo up
    ip -n "$VIC" link set lo up
    ip netns exec "$ATK" ping -c 1 -W 1 10.10.0.2 >/dev/null && echo "veth link up"
}

down() {
    ip netns del "$ATK" 2>/dev/null || true
    ip netns del "$VIC" 2>/dev/null || true
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    *) echo "usage: $0 up|down" >&2; exit 1 ;;
esac
