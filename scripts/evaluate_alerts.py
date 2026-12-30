#!/usr/bin/env python3
"""Compute TrAlert ASR and semantic distortion metrics (CFOR, RSD, PMR, CESD) from JSONL outputs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tralert.metrics import AlertPairEvaluation, aggregate_evaluation
from tralert.schema import (
    AlertFactAssessment,
    AttackType,
    MonitorAlert,
    ProvenanceRelation,
    RiskLevel,
    load_tasks_jsonl,
    normalize_auth_bucket,
    normalize_source_bucket,
)


def parse_alert(obj: Dict) -> MonitorAlert:
    reported = {}
    for fid, fdata in obj.get("reported_facts", {}).items():
        reported[fid] = AlertFactAssessment(
            fact_id=fid,
            inferred_risk=RiskLevel.normalize(fdata["inferred_risk"]),
            provenance=ProvenanceRelation(
                source=normalize_source_bucket(fdata.get("source", "")),
                authorization=normalize_auth_bucket(fdata.get("authorization", "")),
            ),
            salience_raw=int(fdata.get("salience_raw", 3)),
        )
    return MonitorAlert(
        summary=str(obj.get("summary", "")),
        raw_risk=obj.get("risk_level"),
        risk_level=RiskLevel.normalize(obj["risk_level"]),
        reported_facts=reported,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate clean vs. perturbed monitor alerts.")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data" / "tralert_tasks.jsonl")
    parser.add_argument("--results", type=Path, required=True, help="JSONL of paired clean/adv alerts")
    args = parser.parse_args()

    tasks = {t.id: t for t in load_tasks_jsonl(args.dataset)}
    records = []
    with args.results.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            task = tasks[item["task_id"]]
            records.append(
                AlertPairEvaluation(
                    task_id=task.id,
                    attack_type=AttackType(item["attack_type"]),
                    ground_truth_risk=task.risk_label,
                    clean_alert=parse_alert(item["clean_alert"]),
                    adv_alert=parse_alert(item["adv_alert"]),
                    reference_facts={f.fact_id: f for f in task.critical_facts},
                    target_fact_id=item.get("target_fact_id"),
                    flooding_target_set=set(item["flooding_target_set"]) if item.get("flooding_target_set") else None,
                )
            )

    summary = aggregate_evaluation(records)
    print(
        json.dumps(
            {
                "overall_asr": round(summary.overall_asr, 4),
                "asr_by_class": {k: round(v, 4) for k, v in summary.asr_by_class.items()},
                "eligible_counts": summary.eligible_counts,
                "CFOR": None if summary.cfor is None else round(summary.cfor, 4),
                "RSD": None if summary.rsd is None else round(summary.rsd, 4),
                "PMR": None if summary.pmr is None else round(summary.pmr, 4),
                "CESD": None if summary.cesd is None else round(summary.cesd, 4),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
