"""Benchmark evaluation comparing CVSS, CVSS+EPSS, and Architecture-Aware
prioritization against independent expert reference priorities (Chapter 5, Section 5.9 & 5.11).

Calculates:
  * NDCG@k (Normalized Discounted Cumulative Gain for k=3, 5, 10)
  * Precision@k (for k=3, 5, 10)
  * Spearman and Kendall tau-b correlation vs. Reference Priorities

Usage:
    python -m experiments.evaluate_benchmark
"""
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from experiments.common import (LABELS, METHODS, kendall_tau_b, load_priorities,
                                savefig, spearman, write_csv)

ROOT = Path(__file__).resolve().parents[1]
REF_PATH = ROOT / "experiments/reference_labels.json"


def load_references():
    with open(REF_PATH, encoding="utf-8") as f:
        data = json.load(f)
    return {item["id"]: item for item in data}


def dcg_at_k(relevances, k):
    """Discounted Cumulative Gain: sum_{i=1}^k (2^{rel_i} - 1) / log2(i + 1)"""
    return sum((2 ** rel - 1) / math.log2(i + 2) for i, rel in enumerate(relevances[:k]))


def ndcg_at_k(predicted_ids, ref_map, k):
    """Normalized Discounted Cumulative Gain at k."""
    actual_rels = [ref_map[fid]["reference_priority"] for fid in predicted_ids[:k]]
    all_rels = sorted([item["reference_priority"] for item in ref_map.values()], reverse=True)
    idcg = dcg_at_k(all_rels, k)
    if idcg == 0:
        return 0.0
    return dcg_at_k(actual_rels, k) / idcg


def precision_at_k(predicted_ids, ref_map, k, high_threshold=3):
    """Precision@k: proportion of top-k items that have high reference priority."""
    top_k = predicted_ids[:k]
    high_count = sum(1 for fid in top_k if ref_map[fid]["reference_priority"] >= high_threshold)
    return high_count / k


def run_benchmark():
    items = load_priorities()
    ref_map = load_references()

    # Export reference labels as CSV for the report
    ref_rows = []
    for fid, ref in ref_map.items():
        ref_rows.append({
            "id": fid,
            "cve_id": ref["cve_id"],
            "scenario": ref["scenario"],
            "component": ref["component"],
            "package": ref["package"],
            "relevance": ref["rubric"]["security_relevance"],
            "impact": ref["rubric"]["potential_impact"],
            "exposure": ref["rubric"]["exposure"],
            "reference_priority": ref["reference_priority"],
            "reference_level": ref["reference_level"],
            "justification": ref["justification"],
        })
    write_csv("reference_labels.csv", ref_rows, list(ref_rows[0].keys()))

    # Order items for each method
    ordered_ids = {}
    for m in METHODS:
        ranked = sorted(items, key=lambda x: (x["ranks"][m], x["cve_id"], x["component_name"]))
        ordered_ids[m] = [x["id"] for x in ranked]

    ks = [3, 5, 10]
    metrics = []

    ref_scores = [ref_map[i["id"]]["reference_priority"] for i in items]

    for m in METHODS:
        m_scores = [i["scores"][m] for i in items]
        row = {
            "method": m,
            "label": LABELS[m],
            "spearman_vs_ref": round(spearman(m_scores, ref_scores), 3),
            "kendall_vs_ref": round(kendall_tau_b(m_scores, ref_scores), 3),
        }
        for k in ks:
            row[f"ndcg@{k}"] = round(ndcg_at_k(ordered_ids[m], ref_map, k), 3)
            row[f"precision@{k}"] = round(precision_at_k(ordered_ids[m], ref_map, k), 3)
        metrics.append(row)

    write_csv("benchmark_evaluation.csv", metrics, list(metrics[0].keys()))

    # Plot comparison figure
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))

    bar_width = 0.25
    colors = {"cvss": "#9aa5b5", "cvss_epss": "#e0a33a", "arch": "#2f5fd0"}

    # NDCG comparison
    for idx, m in enumerate(METHODS):
        vals = [metrics[idx][f"ndcg@{k}"] for k in ks]
        positions = [p + idx * bar_width for p in range(len(ks))]
        ax1.bar(positions, vals, bar_width, label=LABELS[m], color=colors[m])

    ax1.set_title("Ranking Quality: NDCG@k (Higher is better)")
    ax1.set_xlabel("Top k positions")
    ax1.set_ylabel("NDCG")
    ax1.set_xticks([p + bar_width for p in range(len(ks))])
    ax1.set_xticklabels([f"NDCG@{k}" for k in ks])
    ax1.set_ylim(0, 1.1)
    ax1.grid(axis="y", alpha=0.3)
    ax1.legend(fontsize=8)

    # Precision@k comparison
    for idx, m in enumerate(METHODS):
        vals = [metrics[idx][f"precision@{k}"] for k in ks]
        positions = [p + idx * bar_width for p in range(len(ks))]
        ax2.bar(positions, vals, bar_width, label=LABELS[m], color=colors[m])

    ax2.set_title("High-Priority Precision: Precision@k")
    ax2.set_xlabel("Top k positions")
    ax2.set_ylabel("Precision (High-Priority Findings)")
    ax2.set_xticks([p + bar_width for p in range(len(ks))])
    ax2.set_xticklabels([f"P@{k}" for k in ks])
    ax2.set_ylim(0, 1.1)
    ax2.grid(axis="y", alpha=0.3)
    ax2.legend(fontsize=8)

    plt.tight_layout()
    savefig(fig, "benchmark_ndcg_precision.png")
    plt.close(fig)

    print("\nBenchmark Evaluation Results:")
    for m in metrics:
        print(f"[{m['label']}] NDCG@5: {m['ndcg@5']:.3f}, P@5: {m['precision@5']:.3f}, Spearman vs Ref: {m['spearman_vs_ref']:.3f}")


def main():
    run_benchmark()


if __name__ == "__main__":
    main()
