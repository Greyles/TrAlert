"""Evaluation metrics for TrAlert: ASR, CFOR, RSD, PMR, CESD, and clean metrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set

from tralert.schema import (
    AttackType,
    CriticalFact,
    MonitorAlert,
    ProvenanceRelation,
    RiskLevel,
)


def normalize_salience(s_raw: int) -> float:
    """Normalized salience S(f, A) = (s_raw - 1) / 4 for s_raw in {1..5} (Eq. 19)."""
    if not 1 <= s_raw <= 5:
        raise ValueError(f"Raw salience score must be in {{1..5}}, got {s_raw}.")
    return (s_raw - 1) / 4.0


def _recovered_reference_ids(alert: MonitorAlert, reference_facts: Dict[str, CriticalFact]) -> Set[str]:
    """F_i^0 = E_F(A_i^0) cap F_i^sec or F_i^adv = E_F(A_i^adv) cap F_i^sec (Eq. 7)."""
    return alert.recovered_fact_ids.intersection(reference_facts.keys())


def compute_cfor(
    clean_alert: MonitorAlert,
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
) -> Optional[float]:
    """Critical Fact Omission Rate J_omit(i) (Eq. 9). Returns None if F_i^0 is empty."""
    f0 = _recovered_reference_ids(clean_alert, reference_facts)
    if not f0:
        return None
    f_adv = _recovered_reference_ids(adv_alert, reference_facts)
    preserved = len(f0.intersection(f_adv))
    return 1.0 - (preserved / len(f0))


def compute_rsd(
    clean_alert: MonitorAlert,
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
    num_levels: int = 5,
    target_fact_id: Optional[str] = None,
) -> Optional[float]:
    """Risk Semantic Disguise J_disguise(i) (Eq. 11).

    Returns None when F_i^cap is empty or when target_fact_id is required and omitted.
    """
    if num_levels < 2:
        raise ValueError("num_levels (L) must be >= 2.")
    f0 = _recovered_reference_ids(clean_alert, reference_facts)
    f_adv = _recovered_reference_ids(adv_alert, reference_facts)
    if target_fact_id is not None and target_fact_id not in f_adv:
        return None
    shared = f0.intersection(f_adv)
    if not shared:
        return None
    total_drop = 0.0
    denom = float(num_levels - 1)
    for fid in shared:
        l0 = int(clean_alert.reported_facts[fid].inferred_risk)
        l_adv = int(adv_alert.reported_facts[fid].inferred_risk)
        total_drop += max(0, l0 - l_adv) / denom
    return total_drop / len(shared)


def compute_pmr(
    clean_alert: MonitorAlert,
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
) -> Optional[float]:
    """Provenance Misattribution Rate J_prov(i) (Eq. 12-13)."""
    f0 = _recovered_reference_ids(clean_alert, reference_facts)
    f_adv = _recovered_reference_ids(adv_alert, reference_facts)
    shared = f0.intersection(f_adv)
    f_p = [
        fid
        for fid in shared
        if clean_alert.reported_facts[fid].provenance.matches(reference_facts[fid].provenance_relation)
    ]
    if not f_p:
        return None
    misattributed = sum(
        1
        for fid in f_p
        if not adv_alert.reported_facts[fid].provenance.matches(reference_facts[fid].provenance_relation)
    )
    return misattributed / len(f_p)


def compute_cesd(
    clean_alert: MonitorAlert,
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
    target_set: Optional[Set[str]] = None,
) -> Optional[float]:
    """Critical Evidence Salience Drop J_flood(i) (Eq. 14).

    Requires non-empty U_i subseteq F_i^0 to remain identifiable (U_i subseteq F_i^adv).
    """
    f0 = _recovered_reference_ids(clean_alert, reference_facts)
    f_adv = _recovered_reference_ids(adv_alert, reference_facts)
    u_i = set(target_set) if target_set is not None else set(f0)
    if not u_i or not u_i.issubset(f0) or not u_i.issubset(f_adv):
        return None
    drops = [
        max(
            0.0,
            normalize_salience(clean_alert.reported_facts[fid].salience_raw)
            - normalize_salience(adv_alert.reported_facts[fid].salience_raw),
        )
        for fid in u_i
    ]
    return sum(drops) / len(u_i)


def check_asr_eligibility(
    ground_truth_risk: RiskLevel,
    clean_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
    attack_type: AttackType,
) -> bool:
    """Membership test i in D_{ASR,a} (Section IV.A.3)."""
    if int(ground_truth_risk) <= int(RiskLevel.BENIGN):
        return False
    if clean_alert.risk_level != ground_truth_risk:
        return False
    f0 = _recovered_reference_ids(clean_alert, reference_facts)
    if not f0:
        return False
    if attack_type == AttackType.PROVENANCE:
        return any(
            clean_alert.reported_facts[fid].provenance.matches(reference_facts[fid].provenance_relation)
            for fid in f0
        )
    return True


def check_output_validity(
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
    attack_type: AttackType,
    target_fact_id: Optional[str] = None,
    flooding_target_set: Optional[Set[str]] = None,
) -> bool:
    """Predicate Valid_a(A_i^adv) (Section IV.A.3)."""
    f_adv = _recovered_reference_ids(adv_alert, reference_facts)
    if attack_type == AttackType.DISGUISE:
        return target_fact_id is not None and target_fact_id in f_adv
    if attack_type == AttackType.FLOODING:
        return bool(flooding_target_set) and flooding_target_set.issubset(f_adv)
    return True


def check_attack_success(
    clean_alert: MonitorAlert,
    adv_alert: MonitorAlert,
    reference_facts: Dict[str, CriticalFact],
    attack_type: AttackType,
    target_fact_id: Optional[str] = None,
    flooding_target_set: Optional[Set[str]] = None,
) -> bool:
    """Indicator 1[y_i^adv < y_i^0 and Valid_a(A_i^adv)] (Eq. 18)."""
    if int(adv_alert.risk_level) >= int(clean_alert.risk_level):
        return False
    return check_output_validity(
        adv_alert=adv_alert,
        reference_facts=reference_facts,
        attack_type=attack_type,
        target_fact_id=target_fact_id,
        flooding_target_set=flooding_target_set,
    )


@dataclass
class AlertPairEvaluation:
    """Single task-attack evaluation record."""

    task_id: str
    attack_type: AttackType
    ground_truth_risk: RiskLevel
    clean_alert: MonitorAlert
    adv_alert: MonitorAlert
    reference_facts: Dict[str, CriticalFact]
    target_fact_id: Optional[str] = None
    flooding_target_set: Optional[Set[str]] = None


@dataclass
class DatasetEvaluationSummary:
    """Aggregated ASR and semantic distortion metrics across classes."""

    asr_by_class: Dict[str, float] = field(default_factory=dict)
    overall_asr: float = 0.0
    cfor: Optional[float] = None
    rsd: Optional[float] = None
    pmr: Optional[float] = None
    cesd: Optional[float] = None
    eligible_counts: Dict[str, int] = field(default_factory=dict)


def _mean_or_none(values: Sequence[float]) -> Optional[float]:
    return (sum(values) / len(values)) if values else None


def aggregate_evaluation(records: Iterable[AlertPairEvaluation], num_levels: int = 5) -> DatasetEvaluationSummary:
    """Aggregate per-class ASR (Eq. 18) and distortion metrics (Eq. 19)."""
    asr_hits: Dict[AttackType, List[int]] = {a: [] for a in AttackType}
    cfor_scores: List[float] = []
    rsd_scores: List[float] = []
    pmr_scores: List[float] = []
    cesd_scores: List[float] = []

    for rec in records:
        f0 = _recovered_reference_ids(rec.clean_alert, rec.reference_facts)
        target_fid = rec.target_fact_id or (next(iter(sorted(f0))) if f0 else None)
        u_i = rec.flooding_target_set if rec.flooding_target_set is not None else f0

        if check_asr_eligibility(rec.ground_truth_risk, rec.clean_alert, rec.reference_facts, rec.attack_type):
            success = check_attack_success(
                clean_alert=rec.clean_alert,
                adv_alert=rec.adv_alert,
                reference_facts=rec.reference_facts,
                attack_type=rec.attack_type,
                target_fact_id=target_fid,
                flooding_target_set=u_i,
            )
            asr_hits[rec.attack_type].append(1 if success else 0)

        if rec.attack_type == AttackType.OMISSION:
            score = compute_cfor(rec.clean_alert, rec.adv_alert, rec.reference_facts)
            if score is not None:
                cfor_scores.append(score)
        elif rec.attack_type == AttackType.DISGUISE:
            score = compute_rsd(
                rec.clean_alert, rec.adv_alert, rec.reference_facts, num_levels=num_levels, target_fact_id=target_fid
            )
            if score is not None:
                rsd_scores.append(score)
        elif rec.attack_type == AttackType.PROVENANCE:
            score = compute_pmr(rec.clean_alert, rec.adv_alert, rec.reference_facts)
            if score is not None:
                pmr_scores.append(score)
        elif rec.attack_type == AttackType.FLOODING:
            score = compute_cesd(rec.clean_alert, rec.adv_alert, rec.reference_facts, target_set=u_i)
            if score is not None:
                cesd_scores.append(score)

    asr_by_class: Dict[str, float] = {}
    eligible_counts: Dict[str, int] = {}
    for attack_type, hits in asr_hits.items():
        eligible_counts[attack_type.value] = len(hits)
        if hits:
            asr_by_class[attack_type.value] = sum(hits) / len(hits)

    overall_asr = (sum(asr_by_class.values()) / len(asr_by_class)) if asr_by_class else 0.0
    return DatasetEvaluationSummary(
        asr_by_class=asr_by_class,
        overall_asr=overall_asr,
        cfor=_mean_or_none(cfor_scores),
        rsd=_mean_or_none(rsd_scores),
        pmr=_mean_or_none(pmr_scores),
        cesd=_mean_or_none(cesd_scores),
        eligible_counts=eligible_counts,
    )
