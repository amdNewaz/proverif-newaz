#!/usr/bin/env python3
"""
Reconciles Table III (nRF52840 Memory), Table IV (Latency/Energy),
and Section V-A Analytical Recovery Energy & Parametric Battery-Life Projections.
"""

from __future__ import annotations

V_SUPPLY = 3.30  # Volts (Nordic PPK II reference supply)

TABLE_III_REGIONS = {
    "flash_kb": 949.0,
    "flash_cap_kb": 1024.0,
    "sram_arena_kb": 100.0,
    "sram_model_kb": 68.0,
    "sram_stacks_kb": 26.5,
    "sram_cap_kb": 256.0,
}

TABLE_IV_TASKS = [
    ("Image preproc. & Inference", 2758, 38.09, 346.68),
    ("Local Training (E=20)",       496, 42.10,  68.91),
    ("Model Hashing (Keccak-256)",    9, 18.13,   0.54),
    ("Offline Signing (secp256k1)", 299, 16.26,  16.04),
    ("BLE Comm. (Up & Downlink)",  2953, 31.56, 307.55),
]


def run_reconciliation(verbose: bool = True) -> dict:
    # Table III
    sram_alloc = (
        TABLE_III_REGIONS["sram_arena_kb"]
        + TABLE_III_REGIONS["sram_model_kb"]
        + TABLE_III_REGIONS["sram_stacks_kb"]
    )
    sram_unres = TABLE_III_REGIONS["sram_cap_kb"] - sram_alloc

    # Table IV
    total_ms = sum(t[1] for t in TABLE_IV_TASKS)
    total_e_mj = sum(t[3] for t in TABLE_IV_TASKS)
    crypto_ms = TABLE_IV_TASKS[2][1] + TABLE_IV_TASKS[3][1]
    crypto_e_mj = TABLE_IV_TASKS[2][3] + TABLE_IV_TASKS[3][3]

    total_q_mas = sum((t[1] / 1000.0) * t[2] for t in TABLE_IV_TASKS)
    total_q_mah = total_q_mas / 3600.0
    crypto_q_mas = (9 * 18.13 + 299 * 16.26) / 1000.0
    crypto_q_mah = crypto_q_mas / 3600.0

    # Recovery energy bounds (22.8 ms median, 38.6 ms F7 retry)
    rec_e_low_mj = V_SUPPLY * 18.13 * 0.0228
    rec_e_high_mj = V_SUPPLY * 31.56 * 0.0228
    rec_e_f7_mj = V_SUPPLY * 31.56 * 0.0386
    rec_q_high_mas = 31.56 * 0.0228

    battery_rows = []
    for b_name, cap_mah in [("CR2032", 220.0), ("LiPo", 1000.0)]:
        for interval_m in [5, 15, 60]:
            t_cycle_s = interval_m * 60.0
            t_sleep_s = t_cycle_s - (total_ms / 1000.0)
            for i_sleep_ma in [0.020, 0.100, 0.500]:
                q_sleep_mas = i_sleep_ma * t_sleep_s
                q_base = (total_q_mas - crypto_q_mas + q_sleep_mas) / 3600.0
                q_prop_rec = (total_q_mas + 0.10 * rec_q_high_mas + q_sleep_mas) / 3600.0
                days_base = ((cap_mah / q_base) * interval_m) / 1440.0
                days_rec = ((cap_mah / q_prop_rec) * interval_m) / 1440.0
                impact_pct = 100.0 * (days_base - days_rec) / days_base
                battery_rows.append({
                    "battery": b_name,
                    "interval_min": interval_m,
                    "sleep_ua": int(i_sleep_ma * 1000),
                    "days_base": days_base,
                    "days_prop_10pct_rec": days_rec,
                    "impact_pct": impact_pct,
                })

    summary = {
        "sram_allocated_kb": sram_alloc,
        "sram_pct": 100.0 * sram_alloc / TABLE_III_REGIONS["sram_cap_kb"],
        "sram_unreserved_kb": sram_unres,
        "flash_pct": 100.0 * TABLE_III_REGIONS["flash_kb"] / TABLE_III_REGIONS["flash_cap_kb"],
        "total_ms": total_ms,
        "crypto_ms": crypto_ms,
        "crypto_latency_pct": 100.0 * crypto_ms / total_ms,
        "total_energy_mj": round(total_e_mj, 2),
        "crypto_energy_mj": round(crypto_e_mj, 2),
        "crypto_energy_pct": 100.0 * crypto_e_mj / total_e_mj,
        "total_charge_mah": total_q_mah,
        "crypto_charge_mah": crypto_q_mah,
        "rec_energy_low_mj": rec_e_low_mj,
        "rec_energy_high_mj": rec_e_high_mj,
        "rec_energy_f7_mj": rec_e_f7_mj,
        "battery_rows": battery_rows,
    }

    if verbose:
        print("=== Table III Memory Reconciliation ===")
        print(f"Static SRAM: {sram_alloc:.1f} KB ({summary['sram_pct']:.2f}%) | Unreserved: {sram_unres:.1f} KB")
        print(f"Flash: {TABLE_III_REGIONS['flash_kb']:.1f} KB ({summary['flash_pct']:.2f}%)")
        print("\n=== Table IV Latency & Energy Reconciliation ===")
        print(f"Total Time: {total_ms} ms | Crypto: {crypto_ms} ms ({summary['crypto_latency_pct']:.3f}% < 5%)")
        print(f"Total Energy: {total_e_mj:.2f} mJ | Crypto: {crypto_e_mj:.2f} mJ ({summary['crypto_energy_pct']:.3f}% ~ 2.2%)")
        print(f"Active Charge: {total_q_mah:.5f} mAh/round | Crypto Charge: {crypto_q_mah:.5f} mAh/round")
        print(f"Recovery Energy (22.8 ms): {rec_e_low_mj:.2f}--{rec_e_high_mj:.2f} mJ (F7 38.6 ms: {rec_e_f7_mj:.2f} mJ)")
        cr = [r for r in battery_rows if r["battery"] == "CR2032"]
        lp = [r for r in battery_rows if r["battery"] == "LiPo"]
        cr_min = min(r["days_prop_10pct_rec"] for r in cr)
        cr_max = max(r["days_prop_10pct_rec"] for r in cr)
        lp_min = min(r["days_prop_10pct_rec"] for r in lp)
        lp_max = max(r["days_prop_10pct_rec"] for r in lp)
        print("Transfer Size Budget: 13,198 B (12,912 B dense weights + 286 B reserved tx buffer) | Real 2-arg anchorModelUpdate EIP-155 tx: 175 B (13,087 B payload)")
        print(f"CR2032 Full Grid (20--500 uA x 5--60 min): {cr_min:.1f}--{cr_max:.1f} days")
        print(f"LiPo   Full Grid (20--500 uA x 5--60 min): {lp_min:.1f}--{lp_max:.1f} days")
        print(f"Max Autonomy Impact (10% rec): {max(r['impact_pct'] for r in battery_rows):.2f}%")

    return summary


if __name__ == "__main__":
    run_reconciliation(verbose=True)
