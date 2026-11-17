"""Run all experiments and generate all tables and figures.

Usage:
    python -m experiments.run_all
"""
from experiments import (ablation_study, compare_rankings, evaluate_benchmark,
                         weight_sweep)


def main():
    print("=" * 60)
    print("1. Running ranking comparison (tables + figures)...")
    print("=" * 60)
    compare_rankings.main()

    print("\n" + "=" * 60)
    print("2. Running weight sensitivity sweep...")
    print("=" * 60)
    weight_sweep.main()

    print("\n" + "=" * 60)
    print("3. Running independent benchmark evaluation (NDCG / Precision)...")
    print("=" * 60)
    evaluate_benchmark.main()

    print("\n" + "=" * 60)
    print("4. Running factor ablation analysis...")
    print("=" * 60)
    ablation_study.main()

    print("\n" + "=" * 60)
    print("All experiments completed successfully!")
    print("Outputs stored in: experiments/output/tables/ and experiments/output/figures/")
    print("=" * 60)


if __name__ == "__main__":
    main()
