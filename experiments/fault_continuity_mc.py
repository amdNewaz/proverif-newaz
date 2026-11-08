#!/usr/bin/env python3
"""
Reproduces Section V-C Hardware-Calibrated Monte Carlo Fault-Continuity Simulation
(M = 1,000 independent 20-round runs parameterized by Table IV & Table VI).
"""

from __future__ import annotations

import numpy as np

ROUNDS = 20
M_RUNS = 1000
ROUND_TIME_MS = 6515.0
RECOVERY_POOL = np.array([22.4] * 15 + [23.1] * 15 + [22.8] * 15 + [38.6] * 10 + [24.2] * 10)
PENDING_LATENCY_MS = 21.9


def ci95(arr) -> tuple[float, float]:
    a = np.asarray(arr, dtype=float)
    return float(np.mean(a)), float(1.96 * np.std(a, ddof=1) / np.sqrt(len(a)))


def run_mc(seed: int = 42, verbose: bool = True) -> dict:
    rng = np.random.default_rng(seed)
    out = {"pure_desync": {}, "mixed_with_f4": {}}

    for n in [3, 25, 100]:
        for p_f in [0.05, 0.10, 0.20]:
            nr_part, nr_end, rec_oh = [], [], []
            for _ in range(M_RUNS):
                stalled = np.zeros(n, dtype=bool)
                completed_nr = 0
                total_oh = 0.0
                for _ in range(ROUNDS):
                    faults = rng.random(n) < p_f
                    stalled |= faults
                    completed_nr += int(np.sum(~stalled))
                    nf = int(np.sum(faults))
                    if nf > 0:
                        total_oh += float(np.sum(rng.choice(RECOVERY_POOL, size=nf)))
                nr_part.append(100.0 * completed_nr / (n * ROUNDS))
                nr_end.append(100.0 * np.sum(~stalled) / n)
                rec_oh.append(total_oh / (n * ROUNDS))

            out["pure_desync"][(n, p_f)] = {
                "no_rec_part": ci95(nr_part),
                "no_rec_end": ci95(nr_end),
                "rec_part": 100.0,
                "mean_oh_ms": ci95(rec_oh),
            }

    for n in [3, 25, 100]:
        for p_f in [0.05, 0.10, 0.20]:
            rec_part, rec_oh = [], []
            for _ in range(M_RUNS):
                completed_r = 0
                total_oh = 0.0
                for _ in range(ROUNDS):
                    faults = rng.random(n) < p_f
                    nf = int(np.sum(faults))
                    if nf > 0:
                        is_pend = rng.random(nf) < (10.0 / 75.0)
                        n_pend = int(np.sum(is_pend))
                        n_des = nf - n_pend
                        completed_r += n - n_pend
                        if n_des > 0:
                            total_oh += float(np.sum(rng.choice(RECOVERY_POOL, size=n_des)))
                        if n_pend > 0:
                            total_oh += n_pend * PENDING_LATENCY_MS
                    else:
                        completed_r += n
                rec_part.append(100.0 * completed_r / (n * ROUNDS))
                rec_oh.append(total_oh / (n * ROUNDS))

            out["mixed_with_f4"][(n, p_f)] = {
                "rec_part_single_round": ci95(rec_part),
                "rec_oh_ms": ci95(rec_oh),
            }

    if verbose:
        print(f"=== Section V-C Monte Carlo Fault Continuity (M={M_RUNS}, Weighted Recovery Mean={RECOVERY_POOL.mean():.2f} ms) ===")
        for (n, p_f), st in out["pure_desync"].items():
            mp, cp = st["no_rec_part"]
            me, _ = st["no_rec_end"]
            mo, _ = st["mean_oh_ms"]
            mx, _ = out["mixed_with_f4"][(n, p_f)]["rec_part_single_round"]
            print(
                f"N={n:3d}, p_f={p_f*100:2.0f}% | NoRec Part={mp:5.2f}+-{cp:4.2f}% (End={me:5.1f}%) | "
                f"PropRec Active@R20=100.0% (With F4 Defer={mx:5.2f}%, MeanOH={mo:4.2f} ms = {100*mo/ROUND_TIME_MS:.3f}%)"
            )
    return out


if __name__ == "__main__":
    run_mc(verbose=True)
