"""Train, validate and export NetScope's local, review-only PE file model.

Uses the outputs of file_features.py. Training is optional for maintainers.
The application never downloads training data or loads Python.
"""
import argparse
import gc
import gzip
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from file_features import ARCHIVES, SHARDS, FIELDS, FORMAT

DTYPE = np.dtype([("key", "V32"), ("label", "u1"), ("week", "u1"),
                  ("kind", "u1"), ("ransom", "u1"), ("x", "<f4", (len(FIELDS),))])
assert DTYPE.itemsize == FORMAT.size
PARAMS = dict(objective="binary", metric="binary_logloss", num_leaves=24,
              max_depth=7, max_bin=63, min_data_in_leaf=48, learning_rate=0.09,
              num_threads=2, deterministic=True, force_col_wise=True,
              feature_fraction=0.80, bagging_freq=2, bagging_fraction=0.9,
              lambda_l2=2.0, verbosity=-1, histogram_pool_size=24)
ROUNDS = 112


def shard(root, index):
    # Every occurrence of an identical SHA-256 goes to the same shard. Keep
    # one observation, preferring challenge > test > calibration > training.
    # This makes all evaluation partitions digest-disjoint from fitting.
    chunks, challenge = [], []
    for name in ARCHIVES:
        p = root / name[:-4]
        expected = json.loads((p / "counts.json").read_text())
        count = expected["malicious"] + expected.get("benign", 0)
        if (expected["width"] != len(FIELDS) or
            sum(f.stat().st_size for f in p.glob("*.bin")) != count * FORMAT.size):
            raise ValueError("incomplete extracted data")
        rows = np.fromfile(p / f"{index:02}.bin", dtype=DTYPE)
        chunks.append(rows)
        challenge.append(np.full(len(rows), name == "challenge.zip", dtype=bool))
    rows = np.concatenate(chunks)
    del chunks
    phase = np.select([np.concatenate(challenge), rows["week"] >= 52,
                       rows["week"] >= 48], [3, 2, 1], default=0).astype("u1")
    by_key = np.argsort(rows["key"])
    keys, labels = rows["key"][by_key], rows["label"][by_key]
    if np.any((keys[1:] == keys[:-1]) & (labels[1:] != labels[:-1])):
        raise ValueError("conflicting research labels for identical files")
    order = np.argsort(-phase.astype("i2"), kind="stable")
    _, keep = np.unique(rows["key"][order], return_index=True)
    return rows, phase, order[keep]


def export_node(node, nodes):
    pos = len(nodes)
    nodes.append(None)
    if "leaf_value" in node:
        nodes[pos] = [-1, node["leaf_value"] / SHARDS, 0, 0]
    else:
        if node["decision_type"] != "<=" or node.get("missing_type") == "Zero":
            raise ValueError("unsupported split")
        left = export_node(node["left_child"], nodes)
        right = export_node(node["right_child"], nodes)
        nodes[pos] = [node["split_feature"], node["threshold"], left, right]
    return pos


def eval_forest(x, roots, nodes):
    scores = []
    for values in x:
        score = 0.
        for node in roots:
            while True:
                i, cut, left, right = nodes[node]
                if i < 0:
                    score += cut
                    break
                node = left if float(values[i]) <= cut else right
        scores.append(score)
    return np.array(scores)


def fit(root):
    train = {"rows": 0, "malicious": 0, "ransomTagged": 0, "duplicatesRemoved": 0}
    for index in range(SHARDS):
        rows, phase, keep = shard(root, index)
        train["duplicatesRemoved"] += len(phase) - len(keep)
        ids = keep[phase[keep] == 0]
        x, y = rows["x"][ids], rows["label"][ids]
        train["rows"] += len(y)
        train["malicious"] += int(y.sum())
        train["ransomTagged"] += int(rows["ransom"][ids].sum())
        del rows, phase, keep, ids
        if len(x) < 50000 or len(np.unique(y)) != 2 or not np.isfinite(x).all():
            raise ValueError("unexpected training shard")
        dataset = lgb.Dataset(x, label=y, feature_name=list(FIELDS))
        model = lgb.train(dict(PARAMS, seed=7319+index), dataset, num_boost_round=ROUNDS)
        model.save_model(str(root / f"trees-{index:02}.txt"))
        print("Fit", index + 1, len(y), flush=True)
        del dataset, x, y, model
        gc.collect()
    (root / "fitted.json").write_text(json.dumps(train))


def export(root, output):
    models, nodes, roots = [], [], []
    train = json.loads((root / "fitted.json").read_bytes())
    for index in range(SHARDS):
        model = lgb.Booster(model_file=str(root / f"trees-{index:02}.txt"))
        for tree in model.dump_model()["tree_info"]:
            roots.append(export_node(tree["tree_structure"], nodes))
        models.append(model)
    if len(roots) != ROUNDS * SHARDS:
        raise ValueError("incomplete training")
    results = []
    for index in range(SHARDS):
        rows, phase, keep = shard(root, index)
        ids = keep[phase[keep] != 0]
        x = rows["x"][ids]
        meta = np.stack([rows[k][ids] for k in ("label", "kind", "ransom")] +
                        [phase[ids]], axis=1)
        del rows, phase, keep, ids
        raw = sum(m.predict(x, raw_score=True, num_threads=2) for m in models) / SHARDS
        if not np.isfinite(raw).all():
            raise ValueError("non-finite model result")
        check = x[:32]
        if np.max(np.abs(eval_forest(check, roots, nodes) - raw[:len(check)])) > 1e-10:
            raise ValueError("export changed inference")
        results.append(np.column_stack([meta, raw]))
        print("Validated", index + 1, len(x), flush=True)
    label, kind, ransom, phase, score = np.concatenate(results).T
    # Set once using only the four calibration weeks. Choose the strictest
    # 99.9th percentile across all three groups to protect smaller groups.
    cutoff = float(max(np.quantile(score[(phase == 1) & (kind == k) & (label == 0)],
                                   .999, method="higher") for k in range(3)))
    # High sensitivity is an explicit, less selective operating point.
    # Derive it on the same calibration period only. Do not retune the
    # original alert threshold or change the fitted model from test results.
    sensitive = float(max(np.quantile(score[(phase == 1) & (kind == k) & (label == 0)],
                                      .99, method="higher") for k in range(3)))
    if sensitive >= cutoff:
        raise ValueError("invalid sensitivity ordering")
    if cutoff <= 0:
        raise ValueError("model does not separate the classes")
    flagged = score > cutoff

    def metrics(mask, flagged=flagged):
        return {"malicious": int(sum(mask & (label == 1))),
                "flaggedMalicious": int(sum(mask & (label == 1) & flagged)),
                "benign": int(sum(mask & (label == 0))),
                "flaggedBenign": int(sum(mask & (label == 0) & flagged))}

    evaluation = dict(train=train, calibration=metrics(phase == 1), test=metrics(phase == 2),
                      challenge=metrics(phase == 3),
                      testRansomTagged=metrics((phase == 2) & (ransom == 1)),
                      formats={name: metrics((phase == 2) & (kind == k))
                               for k, name in enumerate(("Win32", "Win64", "Dot_Net"))})
    evaluation["highSensitivity"] = {
        "calibration": metrics(phase == 1, score > sensitive),
        "test": metrics(phase == 2, score > sensitive),
        "challenge": metrics(phase == 3, score > sensitive),
        "testRansomTagged": metrics((phase == 2) & (ransom == 1), score > sensitive),
    }
    # A failed holdout blocks packaging, it never retunes the cut on the test.
    if any(g["flaggedBenign"] * 100 > g["benign"] for g in evaluation["formats"].values()):
        raise ValueError(f"above one percent false alerts on held-out records {evaluation}")
    if evaluation["test"]["flaggedMalicious"] * 3 < evaluation["test"]["malicious"]:
        raise ValueError(f"insufficient discrimination {evaluation}")
    output.mkdir(exist_ok=True)
    forest = dict(schema=1, width=len(FIELDS), roots=roots, nodes=nodes, cutoff=cutoff)
    body = json.dumps(forest, separators=(",", ":"), allow_nan=False).encode()
    target = output / "file-model.json.gz"
    with target.open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as gz:
        gz.write(body)
    report = dict(schema=1, width=len(FIELDS), cutoff=cutoff, sensitive=sensitive, trees=len(roots), nodes=len(nodes),
                  fields=list(FIELDS), evaluation=evaluation,
                  sha256=hashlib.sha256(target.read_bytes()).hexdigest())
    print(json.dumps(evaluation, indent=2))
    (output / "file-model.json").write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--export-only", action="store_true")
    args = parser.parse_args()
    if not args.export_only:
        fit(args.root)
    export(args.root, args.output)
