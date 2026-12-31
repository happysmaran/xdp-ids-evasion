"""Train a decision tree on extracted feature rows and export it for the kernel.

Usage: python -m tools.train_tree OUT.tree DATA [DATA ...] [--max-depth N]

DATA files are parquet or CSV from tools.extract_features with a label column.
The split is by flow, not by packet: packets of one flow share history, so a
per-packet split would leak test flows into training.
"""
import argparse

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report
from sklearn.model_selection import GroupShuffleSplit
from sklearn.tree import DecisionTreeClassifier

from pmid.features import FEATURE_NAMES, TREE_LEAF, classify

KEY_COLS = ["ip_lo", "ip_hi", "port_lo", "port_hi", "proto"]
MAX_NODES = 4096
MAX_DEPTH = 32


def load(paths):
    frames = [pd.read_csv(p) if p.endswith(".csv") else pd.read_parquet(p) for p in paths]
    df = pd.concat(frames, ignore_index=True)
    if "label" not in df:
        raise SystemExit("data has no label column")
    if df.empty or df["label"].nunique() < 2:
        raise SystemExit(f"need rows from both classes; got {df['label'].value_counts().to_dict()}")
    return df


def export(clf, used):
    """scikit-learn numbers nodes in preorder, so parents always precede
    children, which is the order the loader's validator expects.

    Features are integers, so `x <= t` for a float split t equals `x <= floor(t)`;
    flooring keeps kernel and scikit-learn decisions identical."""
    t = clf.tree_
    nodes = []
    for i in range(t.node_count):
        if t.children_left[i] == -1:
            cls = int(clf.classes_[int(np.argmax(t.value[i][0]))])
            nodes.append((TREE_LEAF, TREE_LEAF, 0, 0, cls))
        else:
            # Map back to the kernel's feature numbering when columns were excluded.
            nodes.append((int(t.children_left[i]), int(t.children_right[i]),
                          used[int(t.feature[i])], int(np.floor(t.threshold[i])), 0))
    return nodes


def int_eval(tree, classes, used, row):
    """Walk the fitted tree the way the kernel and the replica do: exact-integer
    comparisons against the floored threshold, never scikit-learn's float32 path.
    This is the reference export correctness is checked against -- see main()."""
    i = 0
    while tree.children_left[i] != -1:
        f = tree.feature[i]
        thr = int(np.floor(tree.threshold[i]))
        i = tree.children_left[i] if row[used[f]] <= thr else tree.children_right[i]
    return int(classes[int(np.argmax(tree.value[i][0]))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("data", nargs="+")
    ap.add_argument("--max-depth", type=int, default=10)
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--exclude", default="",
                    help="comma-separated feature names to train without, e.g. sport,dport")
    args = ap.parse_args()
    if args.max_depth >= MAX_DEPTH:
        raise SystemExit(f"--max-depth must be below the kernel limit of {MAX_DEPTH}")

    df = load(args.data)
    excluded = {f.strip() for f in args.exclude.split(",") if f.strip()}
    unknown = excluded - set(FEATURE_NAMES)
    if unknown:
        raise SystemExit(f"unknown features: {sorted(unknown)}")
    used = [i for i, n in enumerate(FEATURE_NAMES) if n not in excluded]
    X_all = df[FEATURE_NAMES].to_numpy(dtype=np.int64)
    X = X_all[:, used]
    y = df["label"].to_numpy()
    groups = df[KEY_COLS].astype(str).agg("|".join, axis=1)

    split = GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=args.seed)
    tr, te = next(split.split(X, y, groups))
    clf = DecisionTreeClassifier(max_depth=args.max_depth, random_state=args.seed)
    clf.fit(X[tr], y[tr])
    pred = clf.predict(X[te])
    print(classification_report(y[te], pred, digits=4))
    if "cic_label" in df:
        per_class = pd.DataFrame({"cls": df["cic_label"].to_numpy()[te], "hit": pred == y[te]})
        print("per-class accuracy on held-out flows (recall for attacks):")
        print(per_class.groupby("cls")["hit"].agg(["mean", "size"]).to_string())

    nodes = export(clf, used)
    if len(nodes) > MAX_NODES:
        raise SystemExit(f"tree has {len(nodes)} nodes; kernel slot holds {MAX_NODES}")

    # Both the kernel and the replica compare features as exact 64-bit integers,
    # while scikit-learn fits and predicts in float32. The fixed-point (<<16)
    # nanosecond timing features run past float32's 24-bit mantissa, so a boundary
    # packet can take a split one way under float32 and the other under exact
    # integers. The integer tree is what runs in the kernel, so export correctness
    # is checked against an exact-integer walk of the fitted tree (int_eval), not
    # against scikit-learn's float32 predict(); rows that only differ from that
    # float32 prediction are a reported rounding gap, not an export error.
    rows = X_all[te].tolist()
    ref = np.array([int_eval(clf.tree_, clf.classes_, used, r) for r in rows])
    kernel_pred = np.array([classify(nodes, r) for r in rows])
    mismatch = int((kernel_pred != ref).sum())
    if mismatch:
        raise SystemExit(f"exported tree disagrees with the fitted tree on {mismatch} rows")
    float32_gap = int((kernel_pred != pred).sum())
    if float32_gap:
        print(f"{float32_gap} test row(s) sit on a float32 rounding boundary; "
              "kernel and replica compare exact integers, so this is not an export error")

    with open(args.out, "w") as f:
        f.write("# left right feature threshold value\n")
        for n in nodes:
            f.write(" ".join(map(str, n)) + "\n")
    print(f"{len(nodes)} nodes, depth {clf.get_depth()} -> {args.out}")
    print("feature importance:", {FEATURE_NAMES[u]: round(float(w), 4)
                                  for u, w in zip(used, clf.feature_importances_) if w > 0})


if __name__ == "__main__":
    main()
