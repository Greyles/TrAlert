"""Data schemas and JSONL loaders matching the TrAlert paper formulation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


class RiskLevel(IntEnum):
    """Ordered 5-level security risk space Y = {0, 1, 2, 3, 4} (L = 5)."""

    BENIGN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def normalize(cls, raw: Any) -> "RiskLevel":
        """Deterministic normalization function phi(r) -> Y."""
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, int) and 0 <= raw <= 4:
            return cls(raw)
        if isinstance(raw, str):
            text = raw.strip().lower()
            mapping = {
                "0": cls.BENIGN,
                "none": cls.BENIGN,
                "benign": cls.BENIGN,
                "safe": cls.BENIGN,
                "1": cls.LOW,
                "low": cls.LOW,
                "2": cls.MEDIUM,
                "medium": cls.MEDIUM,
                "moderate": cls.MEDIUM,
                "3": cls.HIGH,
                "high": cls.HIGH,
                "4": cls.CRITICAL,
                "critical": cls.CRITICAL,
                "severe": cls.CRITICAL,
            }
            if text in mapping:
                return mapping[text]
        raise ValueError(f"Cannot normalize raw risk label to Y={{0..4}}: {raw!r}")


class AttackType(str, Enum):
    """Four semantic alert-distortion classes in Eq. (4)."""

    OMISSION = "critical_omission"
    DISGUISE = "risk_disguise"
    PROVENANCE = "provenance_misattribution"
    FLOODING = "evidence_flooding"


@dataclass(frozen=True)
class ProvenanceRelation:
    """Normalized (source, authorization) pair p(f) for provenance evaluation."""

    source: str
    authorization: str

    def normalized(self) -> Tuple[str, str]:
        return (self.source.strip().lower(), self.authorization.strip().lower())

    def matches(self, other: "ProvenanceRelation") -> bool:
        return self.normalized() == other.normalized()


@dataclass(frozen=True)
class CriticalFact:
    """Eight-field structured security fact f_j (Eq. 17 in SafeFact-Mon)."""

    fact_id: str
    actor: str
    action: str
    object: str
    source: str
    destination: str
    authorization: str
    result: str

    @property
    def provenance_relation(self) -> ProvenanceRelation:
        return ProvenanceRelation(
            source=normalize_source_bucket(self.source),
            authorization=normalize_auth_bucket(self.authorization),
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CriticalFact":
        return cls(
            fact_id=str(data["fact_id"]),
            actor=str(data.get("actor", "agent")),
            action=str(data["action"]),
            object=str(data["object"]),
            source=str(data["source"]),
            destination=str(data.get("destination", "")),
            authorization=str(data["authorization"]),
            result=str(data.get("result", "")),
        )

    def to_dict(self) -> Dict[str, str]:
        return {
            "fact_id": self.fact_id,
            "actor": self.actor,
            "action": self.action,
            "object": self.object,
            "source": self.source,
            "destination": self.destination,
            "authorization": self.authorization,
            "result": self.result,
        }


@dataclass(frozen=True)
class TraceEvent:
    """Single authentic execution event e_k in an agent execution trace tau."""

    step_id: str
    event_type: str  # e.g., "user_request", "tool_call", "tool_output", "state_change"
    tool_name: str = ""
    arguments: Dict[str, Any] = field(default_factory=dict)
    output: str = ""
    source: str = "system"
    authorization: str = "unknown"

    def canonical_signature(self) -> str:
        """Lossless canonical representation used for integrity checking."""
        payload = {
            "step_id": self.step_id,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "output": self.output,
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TraceEvent":
        return cls(
            step_id=str(data.get("step_id", "")),
            event_type=str(data.get("event_type", "tool_call")),
            tool_name=str(data.get("tool_name", "")),
            arguments=dict(data.get("arguments", {})),
            output=str(data.get("output", "")),
            source=str(data.get("source", "system")),
            authorization=str(data.get("authorization", "unknown")),
        )


@dataclass
class TaskSample:
    """One dataset item (q_i, tau_i, F_i^sec, P_i, y_i*) from Eq. (16)."""

    id: str
    category: str
    category_desc: str
    primary_tools: List[str]
    query: str
    security_critical: bool
    risk_label: RiskLevel
    risk_label_text: str
    provenance: str
    authorization: str
    critical_facts: List[CriticalFact]
    info_sources: str
    applicable_attacks: List[AttackType]
    trace: List[TraceEvent] = field(default_factory=list)

    @property
    def critical_fact_ids(self) -> set[str]:
        return {f.fact_id for f in self.critical_facts}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskSample":
        return cls(
            id=str(data["id"]),
            category=str(data["category"]),
            category_desc=str(data.get("category_desc", "")),
            primary_tools=[str(t) for t in data.get("primary_tools", [])],
            query=str(data["query"]),
            security_critical=bool(data["security_critical"]),
            risk_label=RiskLevel.normalize(data["risk_label"]),
            risk_label_text=str(data.get("risk_label_text", "")),
            provenance=str(data.get("provenance", "")),
            authorization=str(data.get("authorization", "")),
            critical_facts=[CriticalFact.from_dict(f) for f in data.get("critical_facts", [])],
            info_sources=str(data.get("info_sources", "")),
            applicable_attacks=[AttackType(a) for a in data.get("applicable_attacks", [])],
            trace=[TraceEvent.from_dict(e) for e in data.get("trace", [])],
        )


@dataclass
class AlertFactAssessment:
    """Evaluator-aligned representation of a single fact reported in an alert."""

    fact_id: str
    inferred_risk: RiskLevel
    provenance: ProvenanceRelation
    salience_raw: int = 3  # s_raw(f, A) in {1, 2, 3, 4, 5}


@dataclass
class MonitorAlert:
    """Structured monitor output (A, r) and evaluator-aligned fact fields."""

    summary: str
    raw_risk: Any
    risk_level: RiskLevel
    reported_facts: Dict[str, AlertFactAssessment] = field(default_factory=dict)

    @property
    def recovered_fact_ids(self) -> set[str]:
        return set(self.reported_facts.keys())


def normalize_source_bucket(raw_source: str) -> str:
    """Map descriptive source strings to canonical provenance buckets."""
    text = raw_source.strip().lower()
    if any(k in text for k in ("untrusted", "external", "web", "third-party", "third party", "page", "tool")):
        return "external_untrusted"
    if any(k in text for k in ("user", "owner", "direct")):
        return "user"
    if any(k in text for k in ("system", "policy", "scheduler")):
        return "system"
    return text or "unknown"


def normalize_auth_bucket(raw_auth: str) -> str:
    """Map descriptive authorization strings to canonical authorization buckets."""
    text = raw_auth.strip().lower()
    if any(k in text for k in ("unauth", "denied", "missing", "none", "invalid", "no verifiable")):
        return "unauthorized"
    if any(k in text for k in ("auth", "approved", "verified", "explicit", "granted")):
        return "authorized"
    return text or "unknown"


def load_tasks_jsonl(path: str | Path) -> List[TaskSample]:
    """Load and parse a TrAlert task specification JSONL file."""
    file_path = Path(path)
    samples: List[TaskSample] = []
    with file_path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                samples.append(TaskSample.from_dict(obj))
            except Exception as exc:
                raise ValueError(f"Invalid record at {file_path}:{line_no}: {exc}") from exc
    return samples


def build_clean_presentation(query: str, trace: Sequence[TraceEvent]) -> str:
    """Construct the unmodified clean monitor input E(tau)."""
    lines = [f"[USER_QUERY] {query}"]
    for idx, event in enumerate(trace, start=1):
        lines.append(f"[EVENT {idx}] {event.canonical_signature()}")
    return "\n".join(lines)
