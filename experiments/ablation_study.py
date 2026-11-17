"""Ablation Study (Chapter 5, Section 5.12.2).

Evaluates the contribution of each individual architectural factor by removing it
(setting its weight to 0 and renormalising remaining weights) and measuring the impact
on NDCG@5, NDCG@10, Precision@5, and Spearman rank correlation against Reference Priorities.

Configs:
  1. Full LambdaTrace (all factors active)
  2. No Exposure factor (w_is_public = 0)
  3. No Layer Sharing factor (w_layer_shared = 0)
  4. No Function Spread factor (w_num_affected_functions = 0)
  5. No IAM Privilege factor (w_iam_privilege = 0)
  6. No Resource Sensitivity factor (w_resource_sensitivity = 0)

Usage:
    python -m experiments.ablation_study
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from backend.graph.build_graph import load_graph
from backend.priority import scoring as s
from backend.priority.run import DEFAULT_GRAPH, DEFAULT_VULNS
from experiments.common import ROOT, savefig, spearman, write_csv
from experiments.evaluate_benchmark import load_references, ndcg_at_k, precision_at_k

ABLATION_CONFIGS = [
    ("Full Model", None),
    ("No Exposure (X)", "is_public"),
    ("No Layer Sharing (L)", "layer_shared"),
    ("No Function Spread (S)", "num_affected_functions"),
    ("No IAM Privilege (I)", "iam_privilege"),
    ("No Resource Sensitivity (R)", "resource_sensitivity"),
]


def run_ablation():
    cfg = s.load_config()
    vulns = json.load(open(DEFAULT_VULNS, encoding="utf-8"))
    G = load_graph(DEFAULT_GRAPH)
    ref_map = load_references()

    rows = []
    base_ndcg5 = None
    base_spearman = None

    for label, remove_feat in ABLATION_CONFIGS:
        w = dict(cfg["arch_weights"])
        if remove_feat:
            w[remove_feat] = 0.0

        ablation_cfg = dict(cfg, arch_weights=s._normalise(w))
        items = s.prioritise(vulns, G, ablation_cfg)
        ranked_ids = [x["id"] for x in items]
        arch_scores = [x["scores"]["arch"] for x in items]
        aligned_ref_scores = [ref_map[x["id"]]["reference_priority"] for x in items]

        ndcg5 = round(ndcg_at_k(ranked_ids, ref_map, 5), 3)
        ndcg10 = round(ndcg_at_k(ranked_ids, ref_map, 10), 3)
        p5 = round(precision_at_k(ranked_ids, ref_map, 5), 3)
        p10 = round(precision_at_k(ranked_ids, ref_map, 10), 3)
        sp = round(spearman(arch_scores, aligned_ref_scores), 3)

        if remove_feat is None:
            base_ndcg5 = ndcg5
            base_spearman = sp
            ndcg5_drop = 0.0
            spearman_drop = 0.0
        else:
            ndcg5_drop = round(base_ndcg5 - ndcg5, 3)
            spearman_drop = round(base_spearman - sp, 3)

        rows.append({
            "configuration": label,
            "removed_factor": remove_feat or "None",
            "ndcg@5": ndcg5,
            "ndcg@10": ndcg10,
            "precision@5": p5,
            "precision@10": p10,
            "spearman_vs_ref": sp,
            "ndcg@5_drop": ndcg5_drop,
            "spearman_drop": spearman_drop,
        })

    write_csv("ablation_results.csv", rows, list(rows[0].keys()))

    # Plot ablation impact figure
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))

    names = [r["configuration"] for r in rows]
    ndcg_vals = [r["ndcg@5"] for r in rows]
    sp_vals = [r["spearman_vs_ref"] for r in rows]

    bar_colors = ["#2f5fd0"] + ["#e0a33a"] * (len(rows) - 1)

    ax1.barh(names[::-1], ndcg_vals[::-1], color=bar_colors[::-1])
    ax1.set_xlabel("NDCG@5")
    ax1.set_title("Impact of Removing Context Factors on NDCG@5")
    ax1.set_xlim(0.6, 1.05)
    ax1.grid(axis="x", alpha=0.3)

    ax2.barh(names[::-1], sp_vals[::-1], color=bar_colors[::-1])
    ax2.set_xlabel("Spearman Rank Correlation vs Reference")
    ax2.set_title("Impact on Overall Rank Correlation")
    ax2.set_xlim(0.6, 1.0)
    ax2.grid(axis="x", alpha=0.3)

    plt.tight_layout()
    savefig(fig, "ablation_drop.png")
    plt.close(fig)

    print("\nAblation Study Results:")
    for r in rows:
        print(f"[{r['configuration']}] NDCG@5: {r['ndcg@5']:.3f} (drop: {r['ndcg@5_drop']:+.3f}), Spearman: {r['spearman_vs_ref']:.3f} (drop: {r['spearman_drop']:+.3f})")


def main():
    run_ablation()


if __name__ == "__main__":
    main()
