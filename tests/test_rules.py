"""Positive, negative and boundary tests for each rule (documented semantics:
inclusive window, threshold met when count >= threshold)."""
import pytest

from log_analyzer.config import load_config
from log_analyzer.rules import (find_bursts, rule_privileged_change, rule_repeated_access_denied,
                                rule_repeated_failed_logins, rule_success_after_failures,
                                rule_unusual_volume)
from tests.helpers import ev, failures

CFG = load_config()


# ---------- find_bursts ----------
def test_find_bursts_window_is_inclusive():
    assert len(find_bursts(failures(5, step=75), 300, 5)) == 1      # span exactly 300 s
    assert len(find_bursts(failures(5, step=76), 300, 5)) == 0      # span 304 s


# ---------- R1 ----------
@pytest.mark.parametrize("count,expected", [(4, 0), (5, 1), (6, 1)])
def test_r1_boundary_below_at_above(count, expected):
    assert len(rule_repeated_failed_logins(failures(count), "R1", CFG["R1"])) == expected


def test_r1_negative_spread_out_failures():
    assert rule_repeated_failed_logins(failures(8, step=200), "R1", CFG["R1"]) == []


def test_r1_ignores_other_event_types():
    events = [ev(i, i, "LOGIN_SUCCESS") for i in range(10)]
    assert rule_repeated_failed_logins(events, "R1", CFG["R1"]) == []


def test_r1_one_alert_per_burst_not_per_grouping():
    alerts = rule_repeated_failed_logins(failures(6), "R1", CFG["R1"])
    assert len(alerts) == 1 and alerts[0].evidence_event_ids == [1, 2, 3, 4, 5, 6]


def test_r1_password_spray_one_ip_many_users():
    events = [ev(i, i * 5, "LOGIN_FAILED", user=f"u{i}", ip="198.51.100.1") for i in range(1, 7)]
    alerts = rule_repeated_failed_logins(events, "R1", CFG["R1"])
    assert len(alerts) == 1 and alerts[0].affected_entity == "ip=198.51.100.1"


def test_r1_severity_escalates_at_double_threshold():
    assert rule_repeated_failed_logins(failures(9), "R1", CFG["R1"])[0].severity == "Medium"
    assert rule_repeated_failed_logins(failures(10), "R1", CFG["R1"])[0].severity == "High"


def test_r1_skips_events_without_username_or_ip():
    events = [ev(i, i, "LOGIN_FAILED", user="", ip="") for i in range(1, 9)]
    assert rule_repeated_failed_logins(events, "R1", CFG["R1"]) == []


def test_thresholds_are_configurable():
    cfg = dict(CFG["R1"], threshold=3)
    assert len(rule_repeated_failed_logins(failures(3), "R1", cfg)) == 1


# ---------- R2 ----------
def test_r2_positive():
    events = failures(3) + [ev(4, 40, "LOGIN_SUCCESS")]
    a = rule_success_after_failures(events, "R2", CFG["R2"])
    assert len(a) == 1 and a[0].severity == "High" and a[0].evidence_event_ids == [1, 2, 3, 4]


def test_r2_below_min_failures():
    assert rule_success_after_failures(failures(2) + [ev(3, 30, "LOGIN_SUCCESS")], "R2", CFG["R2"]) == []


def test_r2_failures_too_old():
    events = failures(3) + [ev(4, 1000, "LOGIN_SUCCESS")]
    assert rule_success_after_failures(events, "R2", CFG["R2"]) == []


def test_r2_requires_same_user_and_ip():
    other_ip = failures(3) + [ev(4, 40, "LOGIN_SUCCESS", ip="10.9.9.9")]
    other_user = failures(3) + [ev(4, 40, "LOGIN_SUCCESS", user="alice")]
    assert rule_success_after_failures(other_ip, "R2", CFG["R2"]) == []
    assert rule_success_after_failures(other_user, "R2", CFG["R2"]) == []


def test_r2_failure_after_success_does_not_count():
    events = [ev(1, 0, "LOGIN_SUCCESS")] + failures(3, start_id=2, start_offset=5)
    assert rule_success_after_failures(events, "R2", CFG["R2"]) == []


def test_r2_failures_are_not_reused():
    events = failures(3) + [ev(4, 40, "LOGIN_SUCCESS"), ev(5, 50, "LOGIN_SUCCESS")]
    assert len(rule_success_after_failures(events, "R2", CFG["R2"])) == 1


# ---------- R3 ----------
def test_r3_positive_and_case_insensitive():
    events = [ev(1, 0, "ACCOUNT_CREATED", msg="created group=administrators"),
              ev(2, 5, "PRIVILEGE_CHANGE", msg="added to group=sudo")]
    assert len(rule_privileged_change(events, "R3", CFG["R3"])) == 2


def test_r3_negative_non_privileged_group_and_keyword_only():
    events = [ev(1, 0, "PRIVILEGE_CHANGE", msg="added to group=developers"),
              ev(2, 5, "FILE_ACCESS", msg="Opened /etc/sudo group=sudo"),   # wrong event type
              ev(3, 6, "PRIVILEGE_CHANGE", msg="mentions administrators but no group field")]
    assert rule_privileged_change(events, "R3", CFG["R3"]) == []


# ---------- R4 ----------
@pytest.mark.parametrize("count,expected", [(49, 0), (50, 1), (51, 1)])
def test_r4_boundary(count, expected):
    events = [ev(i + 1, i // 2, "FILE_ACCESS", user="svc", ip="198.51.100.7") for i in range(count)]
    assert len(rule_unusual_volume(events, "R4", CFG["R4"])) == expected


def test_r4_spread_over_time_is_normal():
    events = [ev(i + 1, i * 5, "FILE_ACCESS", ip="198.51.100.7") for i in range(100)]
    assert rule_unusual_volume(events, "R4", CFG["R4"]) == []


# ---------- R5 ----------
@pytest.mark.parametrize("count,expected", [(3, 0), (4, 1), (5, 1)])
def test_r5_boundary(count, expected):
    events = [ev(i + 1, i * 10, "ACCESS_DENIED", user="dave") for i in range(count)]
    assert len(rule_repeated_access_denied(events, "R5", CFG["R5"])) == expected
