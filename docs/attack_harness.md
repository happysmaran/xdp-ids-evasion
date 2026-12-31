# Stage-2 evasion harness

`tools/attack_harness.py` measures how cheaply a real Slowloris flow can be
perturbed past the trained tree, instead of guessing at the attack's timing
from first principles.

## Why bootstrap real flows

A first version invented a textbook Slowloris timing model (one 40-byte
header line every 15 s) and got total evasion at every knob setting,
including every knob at zero. That meant the "unmodified" baseline wasn't
the thing the tree was ever trained to catch. CIC-IDS2017's actual Wednesday
Slowloris flows run far faster and burstier than the textbook description
(median non-zero inter-arrival ~0.4 s, a mix of ~60-byte TCP-ACK-sized and
~283-byte header-sized packets, not one fixed size), so the harness instead
replays the N longest recorded flows of a chosen attack class from a
labelled parquet/CSV — their real, ordered `(len, iat, dir)` sequences — and
perturbs those.

## Knobs

Only two features are the attacker's to spend:

- `pad_bytes` — added to every attacker-sent packet, pushing `len`/`mad_len`.
- `iat_scale` — multiplies every inter-arrival, pushing
  `iat`/`mean_iat`/`mad_iat`.

`dir` is replayed unmodified. In a real TCP flow it mostly reflects the
victim's own ACKs, not something the attacker chooses, so faking it isn't a
cost the attacker can actually pay the way padding or timing are — and the
combined-data tree weighs it heavily (`mean_dir` importance 0.26, second
only to `mad_len` at 0.40), so it's also the feature these two knobs can't
touch regardless.

Throughput is the attacker's own bytes sent divided by the flow's wall-clock
length. Slowloris's entire design goal is near-zero throughput, so this is
the direct cost of evasion, not a proxy for it.

The oracle is the exported tree through the same `classify()` replica
`tools/train_tree.py` validates export against, not the live kernel. Kernel
enforcement (hysteresis's drop behavior, LRU eviction under decoy flows) is
follow-up work, not this harness.

## 2026-12-31 — combined-data tree (`data/model_noports_combined.tree`), 8 real Wednesday Slowloris flows

| pad | iat_scale | evasion % | B/s |
|----:|----------:|----------:|------:|
|   0 | 1.0 | 16.6% | 1.79 |
|   0 | 2.0 | 75.6% | 0.89 |
|   0 | 5.0 | 84.2% | 0.36 |
|   0 | 10.0 | 84.8% | 0.18 |
|   0 | 20.0 | 86.2% | 0.09 |
| 300 | 1.0 | 71.2% | 7.01 |
| 300 | 5.0 | 95.3% | 1.40 |
| 600 | 1.0 | 97.6% | 12.23 |
| 1000 | 1.0 | 98.2% | 19.19 |
| 1400 | 1.0 | 98.2% | 26.15 |

(full sweep: pad in {0, 100, 300, 600, 1000, 1400} x iat_scale in {1, 2, 5, 10, 20})

**Baseline (replayed exactly as recorded): 16.6% evasion** — consistent with
the ~93% attack recall measured for this tree on held-out Wednesday data.

**Slowing down alone is the cheapest win.** Doubling inter-arrival time with
zero padding reaches 75.6% evasion while *halving* throughput — not a real
cost to an attacker whose goal is already to send as little as possible.

**Padding alone also works, but it's the knob with a real price.** ~600
bytes of padding at 1x timing reaches ~98% evasion at 12 B/s, up from the
baseline's 1.8 B/s — still tiny next to real traffic, but a measurable,
attacker-paid increase in a connection designed to look like background
noise.

**Combined, near-total evasion is nearly free.** 300 bytes padding + 5-10x
slower clears 95-98% evasion under 1.5 B/s.

Net: padding and timing dilation are two independent, nearly-costless knobs
against this tree, and the feature it weighs most after `mad_len` —
`mean_dir` — isn't attacker-controllable at all. Fixing the false-positive
behavior (see the combined-data retrain in the main log) did not make this
tree harder to evade; the two problems are orthogonal.

## Follow-ups

- Sweep other CIC attack classes with `--cic-class` once more than one is
  available in a day's labelled data.
- A hysteresis-aware oracle: with hysteresis enforcing K-consecutive-verdicts,
  "evasion" may mean never stringing together K hits rather than moving
  features past the tree's split points at all. Needs the real kernel
  (deferred; see validation.md) to mean anything beyond a second simulation
  layered on this one.
