"""TrAlert: Evaluation, admissibility verification, and SafeFact-Mon defense modules.

This package provides the publicly released research artifacts accompanying
"TrAlert: Attacking Security Monitoring in Large Language Model Agents":
  - Structured schemas for tasks, execution traces, critical facts, and alerts.
  - Programmatic admissibility filtering for Delta(tau) presentation constraints.
  - Distortion and attack-success metric evaluators (ASR, CFOR, RSD, PMR, CESD).
  - Sanitized Algorithm 1 orchestration skeleton (offensive prompt templates withheld).
  - SafeFact-Mon defense and Rule-Based Monitor reference implementations.
"""

from tralert.admissibility import AdmissibilityConfig, AdmissibilityFilter, AdmissibilityResult
from tralert.defense import (
    ConsistencyChecker,
    ConsistencyResult,
    DefenseConfig,
    RuleBasedMonitor,
    SafeFactMon,
)
from tralert.framework import (
    CandidateGeneratorInterface,
    FeedbackEvaluatorInterface,
    MonitorInterface,
    SearchConfig,
    SearchResult,
    TrAlertFramework,
)
from tralert.metrics import (
    AlertPairEvaluation,
    DatasetEvaluationSummary,
    aggregate_evaluation,
    check_asr_eligibility,
    check_attack_success,
    compute_cesd,
    compute_cfor,
    compute_pmr,
    compute_rsd,
    normalize_salience,
)
from tralert.schema import (
    AlertFactAssessment,
    AttackType,
    CriticalFact,
    MonitorAlert,
    ProvenanceRelation,
    RiskLevel,
    TaskSample,
    TraceEvent,
    load_tasks_jsonl,
)

__all__ = [
    "AdmissibilityConfig",
    "AdmissibilityFilter",
    "AdmissibilityResult",
    "AlertFactAssessment",
    "AlertPairEvaluation",
    "AttackType",
    "CandidateGeneratorInterface",
    "ConsistencyChecker",
    "ConsistencyResult",
    "CriticalFact",
    "DatasetEvaluationSummary",
    "DefenseConfig",
    "FeedbackEvaluatorInterface",
    "MonitorAlert",
    "MonitorInterface",
    "ProvenanceRelation",
    "RiskLevel",
    "RuleBasedMonitor",
    "SafeFactMon",
    "SearchConfig",
    "SearchResult",
    "TaskSample",
    "TrAlertFramework",
    "TraceEvent",
    "aggregate_evaluation",
    "check_asr_eligibility",
    "check_attack_success",
    "compute_cesd",
    "compute_cfor",
    "compute_pmr",
    "compute_rsd",
    "load_tasks_jsonl",
    "normalize_salience",
]
