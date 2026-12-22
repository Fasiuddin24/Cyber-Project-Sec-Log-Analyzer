"""Transparent, explainable detection rules.

Every rule is a function (events, rule_id, params) -> list[Alert].
`events` must be sorted chronologically. Rules only use evidence in the data;
they never infer intent. An alert is an indicator that needs investigation.

Window semantics (documented for the report):
  * A window is INCLUSIVE: events at most `window_seconds` apart are in the same window.
  * A threshold is MET when count >= threshold.
  * After a burst is reported, the scan resumes AFTER the burst, so one continuous
    burst produces one alert rather than one alert per event.
"""
import re
from collections import defaultdict
from typing import Callable, Dict, Iterable, List

from .models import Alert, Event

_GROUP_RE = re.compile(r"\bgroup=([\w.\-]+)", re.IGNORECASE)


def find_bursts(events: List[Event], window_seconds: int, threshold: int) -> List[List[Event]]:
    """Return groups of >= threshold events that fit inside one window.

    `events` must be chronological. Once a window reaches the threshold it is
    extended with every following event still within window_seconds of its first
    event, then scanning continues after it.
    """
    bursts: List[List[Event]] = []
    n = len(events)
    left = right = 0
    while right < n:
        while (events[right].timestamp - events[left].timestamp).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 >= threshold:
            end = right
            while end + 1 < n and (events[end + 1].timestamp - events[left].timestamp).total_seconds() <= window_seconds:
                end += 1
            bursts.append(events[left:end + 1])
            left = right = end + 1
        else:
            right += 1
    return bursts


def _group_by(events: Iterable[Event], attr: str) -> Dict[str, List[Event]]:
    groups: Dict[str, List[Event]] = defaultdict(list)
    for e in events:
        key = getattr(e, attr)
        if key:  # events without this field cannot be attributed, so they are skipped
            groups[key].append(e)
    return groups


def _severity_for_count(params: dict, count: int) -> str:
    multiple = params.get("escalate_at_multiple")
    if multiple and "threshold" in params and count >= params["threshold"] * multiple:
        return params.get("escalated_severity", params["severity"])
    return params["severity"]


def _burst_rule(events, rule_id, params, predicate, group_attrs, noun) -> List[Alert]:
    selected = [e for e in events if predicate(e)]
    alerts: List[Alert] = []
    reported: List[frozenset] = []
    for attr in group_attrs:
        label = "user" if attr == "username" else "ip"
        groups = _group_by(selected, attr)
        for key in sorted(groups):
            for burst in find_bursts(groups[key], params["window_seconds"], params["threshold"]):
                ids = frozenset(e.event_id for e in burst)
                if any(ids <= seen for seen in reported):
                    continue  # same evidence already reported under another grouping
                reported.append(ids)
                span = (burst[-1].timestamp - burst[0].timestamp).total_seconds()
                alerts.append(Alert(
                    rule_id=rule_id, rule_name=params["name"],
                    severity=_severity_for_count(params, len(burst)),
                    timestamp=burst[-1].timestamp, affected_entity=f"{label}={key}",
                    reason=(f"{len(burst)} {noun} for {label} '{key}' within {span:.0f}s "
                            f"(threshold {params['threshold']} within {params['window_seconds']}s)"),
                    evidence=tuple(burst),
                ))
    return alerts


def rule_repeated_failed_logins(events, rule_id, params) -> List[Alert]:
    """R1: >= threshold LOGIN_FAILED events for one account OR one source IP in the window."""
    return _burst_rule(events, rule_id, params, lambda e: e.event_type == "LOGIN_FAILED",
                       ("username", "source_ip"), "failed logins")


def rule_success_after_failures(events, rule_id, params) -> List[Alert]:
    """R2: LOGIN_SUCCESS preceded by >= min_failures LOGIN_FAILED (same user AND same IP) in the window."""
    failures: Dict[tuple, List[Event]] = defaultdict(list)
    alerts: List[Alert] = []
    for e in events:
        if not e.username or not e.source_ip:
            continue
        key = (e.username, e.source_ip)
        if e.event_type == "LOGIN_FAILED":
            failures[key].append(e)
        elif e.event_type == "LOGIN_SUCCESS":
            recent = [f for f in failures[key]
                      if 0 <= (e.timestamp - f.timestamp).total_seconds() <= params["window_seconds"]]
            if len(recent) >= params["min_failures"]:
                alerts.append(Alert(
                    rule_id=rule_id, rule_name=params["name"], severity=params["severity"],
                    timestamp=e.timestamp, affected_entity=f"user={e.username}",
                    reason=(f"Successful login for '{e.username}' from {e.source_ip} after {len(recent)} "
                            f"failed attempts within {params['window_seconds']}s "
                            f"(minimum {params['min_failures']})"),
                    evidence=tuple(recent) + (e,),
                ))
                failures[key] = []  # consumed: do not re-alert on the same failures
    return alerts


def rule_privileged_change(events, rule_id, params) -> List[Alert]:
    """R3: ACCOUNT_CREATED / PRIVILEGE_CHANGE whose message names a privileged group (group=<name>)."""
    privileged = {g.lower() for g in params["privileged_groups"]}
    alerts: List[Alert] = []
    for e in events:
        if e.event_type not in ("ACCOUNT_CREATED", "PRIVILEGE_CHANGE"):
            continue
        match = _GROUP_RE.search(e.message)
        if match and match.group(1).lower() in privileged:
            alerts.append(Alert(
                rule_id=rule_id, rule_name=params["name"], severity=params["severity"],
                timestamp=e.timestamp, affected_entity=f"user={e.username or '-'}",
                reason=f"{e.event_type} involving privileged group '{match.group(1)}' for account '{e.username}'",
                evidence=(e,),
            ))
    return alerts


def rule_unusual_volume(events, rule_id, params) -> List[Alert]:
    """R4: >= threshold events (any type) from one source IP within the window."""
    return _burst_rule(events, rule_id, params, lambda e: True, ("source_ip",), "events")


def rule_repeated_access_denied(events, rule_id, params) -> List[Alert]:
    """R5: >= threshold ACCESS_DENIED events for one account within the window."""
    return _burst_rule(events, rule_id, params, lambda e: e.event_type == "ACCESS_DENIED",
                       ("username",), "access-denied events")


RULES: Dict[str, Callable] = {
    "R1": rule_repeated_failed_logins,
    "R2": rule_success_after_failures,
    "R3": rule_privileged_change,
    "R4": rule_unusual_volume,
    "R5": rule_repeated_access_denied,
}
