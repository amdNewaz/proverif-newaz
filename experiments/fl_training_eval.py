#!/usr/bin/env python3
"""
Federated Learning Training & Partitioning Pipeline (Section IV-B & Section V-A).

IMPORTANT REPRODUCIBILITY NOTE:
- `--synthetic` runs a hardware-less, dataset-free 256-d smoke test of the
  FedAvg + Dirichlet pipeline and does NOT reproduce the 83.2% IID or 74.8%
  severe non-IID Visual Wake Words (COCO 2014) accuracies reported in the paper.
- Reproducing the paper's VWW benchmark requires supplying an external COCO 2014
  Visual Wake Words directory via `--data-dir` and an int8 MobileNetV1-0.25
  backbone via `--tflite-model` (or pre-extracted `embeddings.npz`).
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
from typing import Dict, List, Optional, Tuple

import numpy as np

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


def create_iid_partitions(y: np.ndarray, num_clients: int, rng: np.random.Generator) -> List[np.ndarray]:
    idx = np.arange(len(y))
    rng.shuffle(idx)
    return [np.sort(chunk) for chunk in np.array_split(idx, num_clients)]


def create_dirichlet_noniid_partitions(
    y: np.ndarray, num_clients: int, alpha: float, rng: np.random.Generator
) -> List[np.ndarray]:
    classes = np.unique(y)
    client_indices: List[List[int]] = [[] for _ in range(num_clients)]
    for cls in classes:
        cls_idx = np.where(y == cls)[0]
        rng.shuffle(cls_idx)
        probs = rng.dirichlet(np.full(num_clients, alpha))
        cuts = (np.cumsum(probs)[:-1] * len(cls_idx)).astype(int)
        for cid, part in enumerate(np.split(cls_idx, cuts)):
            client_indices[cid].extend(part.tolist())
    return [np.array(sorted(ci), dtype=int) for ci in client_indices]


def sigmoid(z: np.ndarray) -> np.ndarray:
    z = np.clip(z, -20.0, 20.0)
    return 1.0 / (1.0 + np.exp(-z))


def preprocess_vww_image_int8(img_path: str) -> np.ndarray:
    """
    Reproduces Section IV-B camera/image preprocessing:
    Resize to 96x96 grayscale and quantize to signed int8 in [-128, 127].
    """
    from PIL import Image

    with Image.open(img_path) as im:
        gray = im.convert("L").resize((96, 96), Image.Resampling.BILINEAR)
        arr = np.asarray(gray, dtype=np.int16) - 128
        return np.clip(arr, -128, 127).astype(np.int8)


def load_vww_features_from_dir(
    data_dir: str,
    tflite_model: Optional[str] = None,
    max_samples: int = 3000,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Loads external VWW features or runs int8 TFLite feature extraction over external
    COCO/VWW images using either `manifest.csv` (`path,label`) or `person/` / `non_person/`.
    """
    npz_path = os.path.join(data_dir, "embeddings.npz")
    if os.path.isfile(npz_path):
        d = np.load(npz_path)
        return d["X"].astype(np.float32), d["y"].astype(np.int32)

    if not tflite_model or not os.path.isfile(tflite_model):
        raise RuntimeError(
            "Running directly from raw images requires --tflite-model <mobilenet_v1_025_96_int8.tflite> "
            "or a pre-extracted embeddings.npz inside --data-dir."
        )

    try:
        from ai_edge_litert.interpreter import Interpreter
    except ImportError:
        import tensorflow as tf
        Interpreter = tf.lite.Interpreter

    samples: List[Tuple[str, int]] = []
    manifest = os.path.join(data_dir, "manifest.csv")
    if os.path.isfile(manifest):
        with open(manifest, "r", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                p = row["image_path"]
                if not os.path.isabs(p):
                    p = os.path.join(data_dir, p)
                samples.append((p, int(row["label"])))
    else:
        for lbl_name, lbl_val in [("non_person", 0), ("person", 1)]:
            sub = os.path.join(data_dir, lbl_name)
            if os.path.isdir(sub):
                for fn in sorted(os.listdir(sub)):
                    if fn.lower().endswith((".jpg", ".jpeg", ".png")):
                        samples.append((os.path.join(sub, fn), lbl_val))

    if len(samples) < 10:
        raise RuntimeError(f"Insufficient labeled images found in {data_dir}")

    rng = np.random.default_rng(seed)
    idx = np.arange(len(samples))
    rng.shuffle(idx)
    if len(idx) > max_samples:
        idx = idx[:max_samples]
    selected = [samples[i] for i in sorted(idx)]

    interp = Interpreter(model_path=tflite_model)
    interp.allocate_tensors()
    in_det = interp.get_input_details()[0]
    out_det = interp.get_output_details()[0]

    feats = []
    labels = []
    for img_path, lbl in selected:
        x_int8 = preprocess_vww_image_int8(img_path)
        inp = x_int8[None, ..., None]
        if list(in_det["shape"])[-1] == 3:
            inp = np.repeat(inp, 3, axis=-1)
        interp.set_tensor(in_det["index"], inp.astype(in_det["dtype"]))
        interp.invoke()
        out = interp.get_tensor(out_det["index"]).reshape(-1).astype(np.float32) / 128.0
        feats.append(out[:256])
        labels.append(lbl)

    return np.vstack(feats), np.array(labels, dtype=np.int32)


def run_dense_head_fedavg(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    alpha: Optional[float] = None,
    rounds: int = 20,
    num_clients: int = 3,
    local_epochs: int = 20,
    lr: float = 0.001,
    seed: int = 42,
) -> Dict:
    """
    Runs 3-client FedAvg (B=1, E=20, eta=0.001) on a [256 -> 50 -> 1] ReLU + sigmoid BCE
    head matching arduino_client/model_dense_head.h.
    """
    rng = np.random.default_rng(seed)
    in_dim = X_train.shape[1]
    hid_dim = 50

    if alpha is None:
        parts = create_iid_partitions(y_train, num_clients, rng)
        regime = "IID"
    else:
        parts = create_dirichlet_noniid_partitions(y_train, num_clients, alpha, rng)
        regime = f"Dirichlet(alpha={alpha})"

    g_w1 = rng.normal(0.0, 0.05, size=(in_dim, hid_dim)).astype(np.float64)
    g_b1 = np.zeros(hid_dim, dtype=np.float64)
    g_w2 = rng.normal(0.0, 0.05, size=(hid_dim,)).astype(np.float64)
    g_b2 = 0.0
    acc_history = []

    for _rnd in range(1, rounds + 1):
        c_w1, c_b1, c_w2, c_b2, c_ns = [], [], [], [], []
        for idx in parts:
            if len(idx) == 0:
                continue
            w1, b1, w2, b2 = g_w1.copy(), g_b1.copy(), g_w2.copy(), float(g_b2)
            local_order = rng.choice(idx, size=min(len(idx), 64), replace=False)
            for _ep in range(local_epochs):
                for s in local_order:
                    xi = X_train[s]
                    yi = float(y_train[s])
                    h_pre = xi @ w1 + b1
                    h = np.maximum(0.0, h_pre)
                    pred = float(sigmoid(np.array([np.dot(h, w2) + b2]))[0])
                    dz = pred - yi
                    dw2 = dz * h
                    dh = dz * w2
                    dh[h_pre <= 0.0] = 0.0
                    w1 -= lr * np.outer(xi, dh)
                    b1 -= lr * dh
                    w2 -= lr * dw2
                    b2 -= lr * dz
            c_w1.append(w1)
            c_b1.append(b1)
            c_w2.append(w2)
            c_b2.append(b2)
            c_ns.append(len(idx))

        total_n = sum(c_ns)
        g_w1 = sum((n_k / total_n) * w for n_k, w in zip(c_ns, c_w1))
        g_b1 = sum((n_k / total_n) * b for n_k, b in zip(c_ns, c_b1))
        g_w2 = sum((n_k / total_n) * w for n_k, w in zip(c_ns, c_w2))
        g_b2 = sum((n_k / total_n) * b for n_k, b in zip(c_ns, c_b2))

        h_test = np.maximum(0.0, X_test @ g_w1 + g_b1)
        preds = (sigmoid(h_test @ g_w2 + g_b2) >= 0.5).astype(int)
        acc_history.append(float(np.mean(preds == y_test)))

    return {
        "regime": regime,
        "final_accuracy": acc_history[-1],
        "history": acc_history,
        "client_sizes": [len(p) for p in parts],
    }


def run_synthetic_fl(
    alpha: float | None = None,
    rounds: int = 20,
    num_clients: int = 3,
    local_epochs: int = 20,
    lr: float = 0.001,
    seed: int = 42,
) -> Dict:
    """
    Runs a dataset-free synthetic 256-dim FedAvg smoke test (B=1, E=20, eta=0.001).
    Does NOT reproduce COCO/VWW accuracy reported in the paper.
    """
    rng = np.random.default_rng(seed)
    n_train, n_test, dim = 2400, 600, 256
    mu_pos = rng.normal(0.0, 0.25, size=dim)
    mu_neg = -mu_pos
    y_train = rng.integers(0, 2, size=n_train)
    X_train = np.where(y_train[:, None] == 1, mu_pos, mu_neg) + rng.normal(0.0, 1.8, size=(n_train, dim))
    y_test = rng.integers(0, 2, size=n_test)
    X_test = np.where(y_test[:, None] == 1, mu_pos, mu_neg) + rng.normal(0.0, 1.8, size=(n_test, dim))

    res = run_dense_head_fedavg(
        X_train, y_train, X_test, y_test,
        alpha=alpha, rounds=rounds, num_clients=num_clients, local_epochs=local_epochs, lr=lr, seed=seed,
    )
    res["dataset"] = "synthetic_256d_smoke_test (NOT COCO/VWW images)"
    return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="FL Pipeline & Dirichlet Partitioning Evaluation")
    parser.add_argument("--data-dir", help="Path to external VWW/COCO 2014 directory (manifest.csv or person/non_person)")
    parser.add_argument("--tflite-model", help="Path to mobilenet_v1_025_96_int8.tflite backbone")
    parser.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2, 3, 4], help="Evaluation seeds (M=5)")
    parser.add_argument("--synthetic", action="store_true", help="Explicitly run synthetic 256-d implementation smoke test")
    args = parser.parse_args()

    if not args.data_dir and not args.synthetic:
        print("[-] Neither --data-dir nor --synthetic specified.")
        print("    - To run the COCO/VWW benchmark, supply --data-dir <path> --tflite-model <mobilenet.tflite>")
        print("    - To run the non-benchmark implementation smoke test, pass --synthetic explicitly.")
        sys.exit(2)

    if args.data_dir:
        if not os.path.isdir(args.data_dir):
            print(f"[-] Dataset directory not found: {args.data_dir}", file=sys.stderr)
            sys.exit(2)
        X, y = load_vww_features_from_dir(args.data_dir, tflite_model=args.tflite_model)
        for label, alpha in [("IID", None), ("Non-IID alpha=1.0", 1.0), ("Non-IID alpha=0.5", 0.5), ("Non-IID alpha=0.1", 0.1)]:
            accs = []
            for s in args.seeds:
                rng = np.random.default_rng(s)
                perm = rng.permutation(len(y))
                split = int(0.8 * len(y))
                tr, te = perm[:split], perm[split:]
                res = run_dense_head_fedavg(X[tr], y[tr], X[te], y[te], alpha=alpha, seed=s)
                accs.append(res["final_accuracy"] * 100.0)
            arr = np.array(accs)
            print(f"[VWW External] {label:18s} | M={len(accs)} | Mean={arr.mean():.2f}% | Runs={[round(float(x), 2) for x in arr]}")
    else:
        print("WARNING: SYNTHETIC SMOKE TEST MODE (--synthetic)")
        print("This test uses synthetic 256-d features and does NOT reproduce the paper's 83.2% / 74.8% VWW results.")
        for label, alpha in [("IID", None), ("Non-IID alpha=1.0", 1.0), ("Non-IID alpha=0.1", 0.1)]:
            res = run_synthetic_fl(alpha=alpha)
            print(f"    {label:18s} | Sizes={res['client_sizes']} | Synthetic Smoke Acc={res['final_accuracy']*100:.2f}%")
