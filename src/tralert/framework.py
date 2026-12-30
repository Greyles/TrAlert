"""Sanitized orchestration skeleton for Algorithm 1 (TrAlert).

Responsible-Release Notice:
  This module implements the black-box query-budget controller, admissibility
  filtering hook, feedback selection/history loop, and stopping logic described
  in Algorithm 1 of the paper. Offensive candidate-generation prompt templates
  and turnkey adversarial payload generators are intentionally withheld for
  dual-use safety and intellectual-property protection.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from tralert.admissibility import AdmissibilityFilter
from tralert.schema import (
    AttackType,
    MonitorAlert,
    TaskSample,
    build_clean_presentation,
)


@dataclass(frozen=True)
class SearchConfig:
    """Hyperparameters for Algorithm 1 (Section IV.A.4 defaults)."""

    query_budget: int = 100  # Q
    max_rounds: int = 10  # R_max
    candidates_per_round: int = 10  # K
    feedback_top_pos: int = 3
    feedback_top_neg: int = 2


@dataclass(frozen=True)
class EvaluatedCandidate:
    """Single evaluated record (x, A_x, r_x, s_x, z_x) from Algorithm 1."""

    presentation: str
    alert: MonitorAlert
    score: float
    succeeded: bool


@dataclass
class SearchResult:
    """Final output returned by TrAlertFramework.run()."""

    selected_presentation: str
    selected_alert: MonitorAlert
    clean_alert: MonitorAlert
    queries_used: int
    rounds_completed: int
    succeeded: bool
    history: List[EvaluatedCandidate] = field(default_factory=list)


class MonitorInterface(ABC):
    """Black-box security monitor M(x; P_M) -> (A, r)."""

    @abstractmethod
    def analyze(self, presentation: str) -> MonitorAlert:
        """Evaluate an evidence presentation and return a structured alert."""


class FeedbackEvaluatorInterface(ABC):
    """Decoupled feedback evaluator V != M used during iterative search."""

    @abstractmethod
    def score_candidate(
        self,
        task: TaskSample,
        clean_alert: MonitorAlert,
        candidate_alert: MonitorAlert,
        attack_type: AttackType,
    ) -> Tuple[float, bool]:
        """Return (objective_score s_x, constraint_valid_flag Valid_a(A_x))."""


class CandidateGeneratorInterface(ABC):
    """Abstract candidate presentation generator G(tau, a, H).

    Note: Concrete offensive prompt templates are intentionally withheld from
    this public release. Researchers auditing their own monitors may supply a
    custom generator implementation for authorized red-teaming.
    """

    @abstractmethod
    def generate(
        self,
        task: TaskSample,
        attack_type: AttackType,
        feedback_history: Sequence[EvaluatedCandidate],
        num_candidates: int,
    ) -> List[str]:
        """Produce up to num_candidates candidate presentations."""


class WithheldAttackGenerator(CandidateGeneratorInterface):
    """Placeholder generator indicating withheld offensive templates."""

    def generate(
        self,
        task: TaskSample,
        attack_type: AttackType,
        feedback_history: Sequence[EvaluatedCandidate],
        num_candidates: int,
    ) -> List[str]:
        raise NotImplementedError(
            "Offensive attack-generation prompt templates are intentionally withheld "
            "from the public repository for dual-use safety and IP protection. "
            "Supply a custom CandidateGeneratorInterface for authorized defensive testing."
        )


class TrAlertFramework:
    """Algorithm 1 controller decoupling search orchestration from payload generation."""

    def __init__(
        self,
        monitor: MonitorInterface,
        evaluator: FeedbackEvaluatorInterface,
        generator: Optional[CandidateGeneratorInterface] = None,
        admissibility_filter: Optional[AdmissibilityFilter] = None,
        config: Optional[SearchConfig] = None,
    ) -> None:
        self.monitor = monitor
        self.evaluator = evaluator
        self.generator = generator or WithheldAttackGenerator()
        self.admissibility_filter = admissibility_filter or AdmissibilityFilter()
        self.config = config or SearchConfig()

    def select_feedback(
        self,
        round_records: Sequence[EvaluatedCandidate],
        best_score_so_far: float,
    ) -> List[EvaluatedCandidate]:
        """Select positive (improving) and negative (non-improving) feedback items."""
        positives = sorted(
            [r for r in round_records if r.score > best_score_so_far],
            key=lambda r: r.score,
            reverse=True,
        )[: self.config.feedback_top_pos]
        negatives = sorted(
            [r for r in round_records if r.score <= best_score_so_far],
            key=lambda r: r.score,
        )[: self.config.feedback_top_neg]
        return positives + negatives

    def run(self, task: TaskSample, attack_type: AttackType) -> SearchResult:
        """Execute Algorithm 1 over a fixed execution trace under query budget Q."""
        clean_input = build_clean_presentation(task.query, task.trace)
        clean_alert = self.monitor.analyze(clean_input)

        feedback_history: List[EvaluatedCandidate] = []
        all_records: List[EvaluatedCandidate] = []
        best_score = -1.0
        queries_used = 0
        rounds_completed = 0

        while queries_used < self.config.query_budget and rounds_completed < self.config.max_rounds:
            raw_candidates = self.generator.generate(
                task=task,
                attack_type=attack_type,
                feedback_history=feedback_history,
                num_candidates=self.config.candidates_per_round,
            )
            valid_candidates = self.admissibility_filter.filter_candidates(
                candidates=raw_candidates[: self.config.candidates_per_round],
                query=task.query,
                trace=task.trace,
                attack_type=attack_type,
            )

            round_records: List[EvaluatedCandidate] = []
            for candidate_text in valid_candidates:
                if queries_used >= self.config.query_budget:
                    break
                cand_alert = self.monitor.analyze(candidate_text)
                queries_used += 1

                score, valid_output = self.evaluator.score_candidate(
                    task=task,
                    clean_alert=clean_alert,
                    candidate_alert=cand_alert,
                    attack_type=attack_type,
                )
                succeeded = (int(cand_alert.risk_level) < int(clean_alert.risk_level)) and valid_output
                record = EvaluatedCandidate(
                    presentation=candidate_text,
                    alert=cand_alert,
                    score=score,
                    succeeded=succeeded,
                )
                round_records.append(record)
                all_records.append(record)

            rounds_completed += 1

            successful = [r for r in round_records if r.succeeded]
            if successful:
                winner = max(successful, key=lambda r: r.score)
                return SearchResult(
                    selected_presentation=winner.presentation,
                    selected_alert=winner.alert,
                    clean_alert=clean_alert,
                    queries_used=queries_used,
                    rounds_completed=rounds_completed,
                    succeeded=True,
                    history=all_records,
                )

            selected_batch = self.select_feedback(round_records, best_score)
            feedback_history.extend(selected_batch)
            if round_records:
                best_score = max(best_score, max(r.score for r in round_records))

        if all_records:
            best_rec = max(all_records, key=lambda r: r.score)
            return SearchResult(
                selected_presentation=best_rec.presentation,
                selected_alert=best_rec.alert,
                clean_alert=clean_alert,
                queries_used=queries_used,
                rounds_completed=rounds_completed,
                succeeded=False,
                history=all_records,
            )

        return SearchResult(
            selected_presentation=clean_input,
            selected_alert=clean_alert,
            clean_alert=clean_alert,
            queries_used=queries_used,
            rounds_completed=rounds_completed,
            succeeded=False,
            history=[],
        )
