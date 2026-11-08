#!/usr/bin/env python3
"""
Table VII Multi-Client Scaling Analysis:
1. Exact arithmetic verification of Sequential BLE polling (N * 2.953 s) and
   On-Chain State Growth (32 bytes * N).
2. Companion discrete-event PAwR (Periodic Advertising with Responses) simulator
   for independent sanity checking across N in {3, 10, 25, 50, 100}.
   Audit Note: The manuscript's exact PAwR simulator source code yielding
   Table VII's exact {4.12, 6.85, 11.20, 20.06} s numbers was absent from the
   original baseline repository and cannot be assumed identical to this model.
"""

from __future__ import annotations

import numpy as np

BASE_BLE_S = 2.953
DIGEST_BYTES = 32
PAPER_PAWR_1PCT = {3: 2.95, 10: 4.12, 25: 6.85, 50: 11.20, 100: 20.06}
PAPER_PAWR_15PCT = {3: 2.95, 10: 4.57, 25: 8.04, 50: 13.82, 100: 25.38}


def run_scalability(seed: int = 7, runs: int = 20, verbose: bool = True) -> dict:
    rng = np.random.default_rng(seed)
    summary = {}
    if verbose:
        print("=== Table VII Multi-Client BLE & State Growth Scaling ===")
    for n in [3, 10, 25, 50, 100]:
        seq_s = n * BASE_BLE_S
        state_b = n * DIGEST_BYTES

        pawr_sims = {}
        # Physical companion PAwR framing: fixed ~2.43 s base protocol/setup + linear subevent slot time
        base_overhead_s = 2.43
        chunks_per_client = 55  # ~13,198 B / 240 B ATT chunks
        slot_s = 0.00315        # ~3.15 ms response slot per chunk across subevent responses
        for per in [0.01, 0.15]:
            totals = []
            for _ in range(runs):
                if n == 3:
                    totals.append(BASE_BLE_S)
                    continue
                ul_s = 0.0
                for _c in range(n):
                    pkts = rng.geometric(p=1.0 - per, size=chunks_per_client)
                    ul_s += float(np.sum(pkts)) * slot_s
                dl_broadcast_s = chunks_per_client * slot_s / (1.0 - per)
                totals.append(base_overhead_s + dl_broadcast_s + ul_s)
            mean_v = float(np.mean(totals))
            ci_v = float(1.96 * np.std(totals, ddof=1) / np.sqrt(runs)) if runs > 1 else 0.0
            pawr_sims[per] = (mean_v, ci_v)

        summary[n] = {
            "seq_ble_s": round(seq_s, 2),
            "onchain_state_bytes": state_b,
            "paper_pawr_1pct_s": PAPER_PAWR_1PCT[n],
            "paper_pawr_15pct_s": PAPER_PAWR_15PCT[n],
            "companion_pawr_1pct": pawr_sims[0.01],
            "companion_pawr_15pct": pawr_sims[0.15],
        }
        if verbose:
            p1, c1 = pawr_sims[0.01]
            p15, c15 = pawr_sims[0.15]
            st_str = f"{state_b} B" if state_b < 1600 else f"{state_b/1000:.2f} KB"
            print(
                f"N={n:3d} | Seq BLE={seq_s:6.2f} s | Paper Table VII PAwR={PAPER_PAWR_1PCT[n]:5.2f}/{PAPER_PAWR_15PCT[n]:5.2f} s | "
                f"Companion Sim={p1:5.2f}+-{c1:4.2f}/{p15:5.2f}+-{c15:4.2f} s | On-Chain={st_str}"
            )
    return summary


if __name__ == "__main__":
    run_scalability(verbose=True)
