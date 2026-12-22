"""Common data structures shared by every module."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Tuple


@dataclass(frozen=True)
class Event:
    """A normalized log event. event_id is the line number in the input file."""

    event_id: int
    timestamp: datetime
    source: str
    event_type: str
    username: str
    source_ip: str
    message: str


@dataclass(frozen=True)
class RejectedRecord:
    """A record that could not be parsed. Kept so errors are never silently lost."""

    line_number: int
    reason: str


@dataclass
class Alert:
    """An indicator that requires analyst review. It is NOT proof of an attack."""

    rule_id: str
    rule_name: str
    severity: str
    timestamp: datetime
    affected_entity: str
    reason: str
    evidence: Tuple[Event, ...] = field(default_factory=tuple)
    alert_id: str = ""

    @property
    def evidence_event_ids(self) -> List[int]:
        return [e.event_id for e in self.evidence]

    def evidence_summary(self, limit: int = 10) -> str:
        parts = [
            f"line {e.event_id}: {e.timestamp.isoformat()} {e.event_type} "
            f"user={e.username or '-'} ip={e.source_ip or '-'}"
            for e in self.evidence[:limit]
        ]
        extra = len(self.evidence) - limit
        if extra > 0:
            parts.append(f"(+{extra} more events)")
        return " | ".join(parts)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.isoformat(),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "affected_entity": self.affected_entity,
            "reason": self.reason,
            "evidence_event_ids": self.evidence_event_ids,
            "evidence_summary": self.evidence_summary(),
        }
