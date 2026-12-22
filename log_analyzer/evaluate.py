"""Evaluation against labelled scenarios.

Unit of analysis: one (scenario, rule) PAIR.
  * Expected = the rule is listed in the scenario's `expected_rules` label.
  * Actual   = at least one alert of that rule has evidence events inside the scenario.
  TP: expected & actual    FP: not expected & actual
  FN: expected & not actual   TN: not expected & not actual
"""
import csv
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

from .models import Alert


def load_labels(path) -> List[dict]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Labels file not found: {p}")
    scenarios = []
    with open(p, "r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            scenarios.append({
                "scenario_id": row["scenario_id"],
                "description": row["description"],
                "label": row["label"],
                "expected_rules": [r for r in row["expected_rules"].split(";") if r],
                "event_ids": {int(i) for i in row["event_ids"].split(";") if i},
            })
    return scenarios


def _ratio(num: int, den: int) -> Optional[float]:
    return None if den == 0 else num / den  # None = undefined / not applicable (never silently 0)


def compute_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, Optional[float]]:
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    if precision is None or recall is None or (precision + recall) == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": precision,
            "recall": recall, "f1": f1, "false_positive_rate": _ratio(fp, fp + tn)}


def evaluate(alerts: List[Alert], scenarios: List[dict], rule_ids: List[str]) -> dict:
    fired = defaultdict(set)  # rule_id -> scenario ids with at least one alert
    for alert in alerts:
        evidence = set(alert.evidence_event_ids)
        for s in scenarios:
            if evidence & s["event_ids"]:
                fired[alert.rule_id].add(s["scenario_id"])

    counts = {r: {"TP": 0, "FP": 0, "TN": 0, "FN": 0} for r in rule_ids}
    details = []
    for s in scenarios:
        for r in rule_ids:
            expected = r in s["expected_rules"]
            actual = s["scenario_id"] in fired[r]
            outcome = ("TP" if actual else "FN") if expected else ("FP" if actual else "TN")
            counts[r][outcome] += 1
            if outcome in ("FP", "FN"):
                details.append({"scenario_id": s["scenario_id"], "rule_id": r, "outcome": outcome,
                                "description": s["description"]})
    overall = {k: sum(c[k] for c in counts.values()) for k in ("TP", "FP", "TN", "FN")}
    return {
        "unit_of_analysis": "(scenario, rule) pair",
        "scenarios": len(scenarios),
        "overall": compute_metrics(overall["TP"], overall["FP"], overall["TN"], overall["FN"]),
        "per_rule": {r: compute_metrics(c["TP"], c["FP"], c["TN"], c["FN"]) for r, c in counts.items()},
        "errors": details,
    }


def fmt(value: Optional[float]) -> str:
    return "undefined" if value is None else f"{value:.3f}"
