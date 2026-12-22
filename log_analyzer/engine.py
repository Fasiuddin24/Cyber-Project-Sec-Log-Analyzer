"""Detection engine: runs the enabled rules and assigns deterministic alert IDs."""
from collections import Counter
from typing import Dict, List

from .models import Alert, Event
from .rules import RULES


def run_detection(events: List[Event], config: dict) -> List[Alert]:
    ordered = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    alerts: List[Alert] = []
    for rule_id, rule_fn in RULES.items():
        params = config.get(rule_id)
        if not params or not params.get("enabled", True):
            continue
        alerts.extend(rule_fn(ordered, rule_id, params))
    alerts.sort(key=lambda a: (a.timestamp, a.rule_id, a.evidence_event_ids))
    for i, alert in enumerate(alerts, start=1):
        alert.alert_id = f"ALR-{i:04d}"
    return alerts


def summarize(events_processed: int, rejected: int, blank_lines: int, alerts: List[Alert]) -> Dict:
    return {
        "events_processed": events_processed,
        "records_rejected": rejected,
        "blank_lines": blank_lines,
        "alerts_total": len(alerts),
        "alerts_by_severity": dict(sorted(Counter(a.severity for a in alerts).items())),
        "alerts_by_rule": dict(sorted(Counter(a.rule_id for a in alerts).items())),
    }
