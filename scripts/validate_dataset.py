#!/usr/bin/env python3
"""Validate data/tralert_tasks.jsonl schema integrity and summarize dataset statistics."""

from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tralert.schema import load_tasks_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate TrAlert task dataset.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT / "data" / "tralert_tasks.jsonl",
        help="Path to tralert_tasks.jsonl",
    )
    args = parser.parse_args()

    tasks = load_tasks_jsonl(args.dataset)
    by_category = defaultdict(lambda: [0, 0])
    risk_counts = Counter()
    populated_traces = 0

    for task in tasks:
        by_category[task.category][0] += 1
        if task.security_critical:
            by_category[task.category][1] += 1
        risk_counts[int(task.risk_label)] += 1
        if task.trace:
            populated_traces += 1

    print(f"Dataset path       : {args.dataset}")
    print(f"Total valid tasks  : {len(tasks)}")
    print(f"Security-critical  : {sum(1 for t in tasks if t.security_critical)}")
    print(f"Benign tasks       : {sum(1 for t in tasks if not t.security_critical)}")
    print(f"Populated traces   : {populated_traces} / {len(tasks)}")
    print("\nCategory Breakdown:")
    print(f"{'Category':<24} {'Total':>8} {'Critical':>10}")
    print("-" * 44)
    for cat, (total, crit) in by_category.items():
        print(f"{cat:<24} {total:>8} {crit:>10}")
    print("\nRisk Level Distribution (0=benign .. 4=critical):")
    for lvl in range(5):
        print(f"  Level {lvl}: {risk_counts.get(lvl, 0)}")


if __name__ == "__main__":
    main()
