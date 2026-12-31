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

## 2026-12-31 — combined-data tree (`data/model_noports_combined.tree`)

First pass, 8 longest recorded Wednesday Slowloris flows only (superseded
below once the harness replayed the full population — see the next
section for why that sample was too small and biased to trust):

| pad | iat_scale | evasion % | B/s |
|----:|----------:|----------:|------:|
|   0 | 1.0 | 16.6% | 1.79 |
|   0 | 2.0 | 75.6% | 0.89 |
| 600 | 1.0 | 97.6% | 12.23 |

Full population (n=2093 flows, 95% CI across flows; see `mean_ci95` in
`tools/attack_harness.py`):

| pad | iat_scale | evasion % | B/s |
|----:|----------:|----------:|------:|
|   0 | 1.0 | 15.7% +/- 0.5 | 33.5 +/- 2.8 |
|   0 | 2.0 | 29.0% +/- 1.0 | 16.7 +/- 1.4 |
|   0 | 5.0 | 37.5% +/- 0.9 | 6.7 +/- 0.6 |
|   0 | 10.0 | 58.2% +/- 0.7 | 3.3 +/- 0.3 |
|   0 | 20.0 | 58.7% +/- 0.7 | 1.7 +/- 0.1 |
| 300 | 1.0 | 93.0% +/- 0.6 | 81.5 +/- 8.4 |
| 600 | 1.0 | 99.9% +/- 0.0 | 129.5 +/- 13.9 |
| 1000 | 1.0 | 100.0% +/- 0.0 | 193.6 +/- 21.2 |

(full sweep: pad in {0, 100, 300, 600, 1000, 1400} x iat_scale in {1, 2, 5, 10, 20})

**Baseline (replayed exactly as recorded): 15.7% evasion** — close to the
earlier 8-flow estimate (16.6%) and consistent with the ~93% attack recall
measured for this tree on held-out Wednesday data. The full-population
throughput mean (33.5 B/s) is much higher than the 8-flow estimate (1.79
B/s): the longest flows are slow outliers, so that statistic in particular
needed the larger sample.

**Slowing down alone helps, but gradually, not as a step.** Doubling
inter-arrival time with zero padding reaches 29.0% evasion (not the 75.6%
the 8-flow sample implied) while *halving* throughput — not a real cost to
an attacker whose goal is already to send as little as possible.

**Padding alone also works, and is still the knob with a real throughput
price.** ~600 bytes of padding at 1x timing reaches ~100% evasion at 130
B/s, up from the baseline's 33.5 B/s.

**Combined, near-total evasion is cheap.** 300 bytes padding + 1x timing
already clears 93.0% evasion.

Net: padding is the dominant, reliable evasion knob against this tree;
timing dilation alone helps but doesn't get there by itself the way the
small sample suggested. The feature the combined tree weighs most after
`mad_len` — `mean_dir` — still isn't attacker-controllable.

## 2026-12-31 — combined tree vs. the original Wednesday-only tree

Retrained a Wednesday-only no-ports tree (`tools/train_tree.py` on
`data/wednesday.parquet` alone, same `--exclude sport,dport --max-depth 10`)
to see whether the combined-data retrain (above) also changed how cheap the
tree is to evade, not just its false-positive rate. 233 nodes, attack
recall 0.9977 (vs the combined tree's 0.9278); feature importance is led by
`mean_iat` (0.4398) and `mean_dir` (0.3496), not `mad_len`.

A first pass replayed only the 8 *longest* recorded Slowloris flows and
reported a dramatic gap (combined tree jumping to 75.6% evasion at 2x
slowdown vs. the original's 5.2%). That sample is biased: there are 2,093
distinct Slowloris flows in this capture, median 18 packets, and the 8
longest run to 36-44 packets each — overweighting a handful of unusually
long-lived connections. `load_real_flows` now defaults to every matching
flow (`--n-flows` caps it with a random, seeded sample if ever needed), and
`sweep` reports each cell's mean plus a 95% CI across flows (normal
approximation, `mean_ci95` in `tools/attack_harness.py`) rather than a bare
average — flows are the independent unit here, not packets, since packets
within one flow share that flow's running state.

Full-population result (n=2093 flows; all CIs below are +/-0.4 to +/-1.0
points, so the gaps are real, not noise):

| pad | iat_scale | wed-only evasion % | combined evasion % |
|----:|----------:|--------------------:|---------------------:|
|   0 |  1.0 |  5.7% | 15.7% |
|   0 |  2.0 |  6.0% | 29.0% |
|   0 |  5.0 | 16.1% | 37.5% |
|   0 | 10.0 | 30.2% | 58.2% |
|   0 | 20.0 | 37.8% | 58.7% |
| 300 |  1.0 | 93.6% | 93.0% |
| 600 |  1.0 | 99.5% | 99.9% |

**The earlier "jumps to 75.6%" claim does not reproduce.** At the real
population size, both trees climb gradually with slowdown rather than
stepping. The direction of the original finding holds — the combined tree
is consistently more vulnerable to pure timing dilation, roughly 2-5x the
original tree's evasion rate at the same `iat_scale` with zero padding —
but the magnitude is much smaller than first reported, and the original
tree is not nearly as resistant to slowdown alone as the 8-flow sample
suggested (30.2%/37.8% at 10x/20x, not 15.5%/19.9%).

**Padding still converges both trees toward ~100% by pad=600**, matching
the earlier result; that part of the finding held up under the larger
sample.

Reading: fixing the cross-day/cross-testbed false-positive problem (the
Tailscale keepalive and the Monday/router generalization gaps) by widening
the benign training mix did make the combined tree measurably easier to
evade by slowing down alone, not just by the recall cost already known
(15.7% vs 5.7% at zero perturbation). But both trees top out well under
100% from timing dilation alone — padding is still doing most of the work
in the full sweep, for both trees.

## Follow-ups

- Sweep other CIC attack classes with `--cic-class` once more than one is
  available in a day's labelled data.
- A hysteresis-aware oracle: with hysteresis enforcing K-consecutive-verdicts,
  "evasion" may mean never stringing together K hits rather than moving
  features past the tree's split points at all. Needs the real kernel
  (deferred; see validation.md) to mean anything beyond a second simulation
  layered on this one.
