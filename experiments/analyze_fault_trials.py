#!/usr/bin/env python3
"""
Controlled Fault-Injection Audit Script (Table VI).
- With `--csv <fault_trials.csv>`: parses per-trial experimental logs with columns
  `trial_id,fault_type,recovery_status,recovery_latency_ms` and computes N,
  success/rejection counts, overall empirical median, IQR, min/max, and per-condition
  medians (including F5/F6 rejection latencies).
- Default / `--check-table-vi`: reconciles Table VI published counts/subgroup medians
  without fabricating missing raw hardware trial timestamps.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from typing import Dict, List
import numpy as np

TABLE_VI_GROUPS = [
    ("F1", "JSON-RPC rejection",   15, 22.4, "Recovered"),
    ("F2", "Mempool eviction",     15, 23.1, "Recovered"),
    ("F3", "Stale nonce",          15, 22.8, "Recovered"),
    ("F4", "Pending transaction",  10, 21.9, "Safely deferred"),
    ("F5", "Payload modification", 15,  4.2, "Rejected"),
    ("F6", "Token replay",         10,  1.1, "Rejected"),
    ("F7", "BLE link loss",        10, 38.6, "Recovered"),
    ("F8", "Client reset",         10, 24.2, "Recovered"),
]


def analyze_raw_csv(csv_path: str) -> Dict:
    rows = []
    by_cond: Dict[str, List[float]] = defaultdict(list)
    by_status: Dict[str, int] = defaultdict(int)
    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            lat = float(r["recovery_latency_ms"])
            ftype = r["fault_type"].strip()
            status = r["recovery_status"].strip()
            rows.append((int(r["trial_id"]), ftype, status, lat))
            by_cond[ftype].append(lat)
            by_status[status] += 1

    lats = np.array([x[3] for x in rows], dtype=np.float64)
    q1, med, q3 = np.percentile(lats, [25, 50, 75])
    print(f"=== Raw Fault-Injection CSV Audit ({csv_path}) ===")
    print(f"Total Trials N={len(rows)} | Outcomes={dict(by_status)}")
    print(f"Overall Median={med:.2f} ms | IQR={q3-q1:.2f} ms (Q1={q1:.2f}, Q3={q3:.2f}) | Min={lats.min():.2f} | Max={lats.max():.2f}")
    for cond in sorted(by_cond.keys()):
        arr = np.array(by_cond[cond], dtype=np.float64)
        print(f"  {cond:4s}: N={len(arr):2d} | Median={np.median(arr):.2f} ms | Min={arr.min():.2f} | Max={arr.max():.2f}")
    return {"n": len(rows), "median_ms": float(med), "iqr_ms": float(q3 - q1)}


def check_table_vi_summary() -> Dict:
    total_n = sum(g[2] for g in TABLE_VI_GROUPS)
    recovered_rows = [g for g in TABLE_VI_GROUPS if g[4] == "Recovered"]
    recovered_n = sum(g[2] for g in recovered_rows)
    recovered_mean = sum(g[2] * g[3] for g in recovered_rows) / recovered_n
    deferred_n = sum(g[2] for g in TABLE_VI_GROUPS if g[4] == "Safely deferred")
    rejected_n = sum(g[2] for g in TABLE_VI_GROUPS if g[4] == "Rejected")

    pooled_from_medians = []
    for _, _, n, med, _ in TABLE_VI_GROUPS:
        pooled_from_medians.extend([med] * n)
    reconstructed_median = float(np.median(pooled_from_medians))

    print("=== Table VI Aggregate Summary Check ===")
    print(f"Counts: N={total_n} (Recovered={recovered_n}, Deferred={deferred_n}, Rejected={rejected_n})")
    print(f"Weighted Mean across 65 Recovered Trials: {recovered_mean:.2f} ms (used in Section V-C Monte Carlo)")
    print(f"Median reconstructed strictly from aggregated subgroup medians: {reconstructed_median:.2f} ms")
    print("Note: The paper reports 22.8 ms as the unpooled empirical median of the original 100 individual hardware trials.")
    print("      Provide raw per-trial hardware measurements with --csv <fault_trials.csv> for independent unpooled audit.")
    return {
        "total_n": total_n,
        "recovered_n": recovered_n,
        "deferred_n": deferred_n,
        "rejected_n": rejected_n,
        "recovered_weighted_mean_ms": recovered_mean,
        "subgroup_reconstructed_median_ms": reconstructed_median,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze Table VI 100-trial fault-injection measurements")
    parser.add_argument("--csv", help="Path to raw fault_trials.csv (trial_id,fault_type,recovery_status,recovery_latency_ms)")
    args = parser.parse_args()
    if args.csv:
        analyze_raw_csv(args.csv)
    else:
        check_table_vi_summary()
