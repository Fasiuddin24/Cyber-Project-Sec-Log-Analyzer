import csv
import json
import sqlite3

from log_analyzer.cli import main
from log_analyzer.config import ConfigError, load_config, validate_config
from log_analyzer.engine import run_detection
from log_analyzer.evaluate import compute_metrics, evaluate, load_labels
from log_analyzer.generator import write_dataset
from log_analyzer.parser import parse_log_file
from log_analyzer.redact import Redactor
from log_analyzer.storage import _csv_safe
import pytest


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    return write_dataset(tmp_path_factory.mktemp("data"), seed=42)


def alert_signature(alerts):
    return [(a.alert_id, a.rule_id, a.severity, a.timestamp, tuple(a.evidence_event_ids)) for a in alerts]


def test_end_to_end_expected_alerts(dataset):
    parsed = parse_log_file(dataset / "auth_log.csv")
    assert not parsed.rejected
    alerts = run_detection(parsed.events, load_config())
    by_rule = {}
    for a in alerts:
        by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
    assert by_rule == {"R1": 5, "R2": 2, "R3": 2, "R4": 1, "R5": 1}
    assert all(a.evidence and a.reason and a.alert_id for a in alerts)


def test_repeatability(dataset):
    cfg = load_config()
    runs = [alert_signature(run_detection(parse_log_file(dataset / "auth_log.csv").events, cfg)) for _ in range(3)]
    assert runs[0] == runs[1] == runs[2]


def test_dataset_generation_is_deterministic(tmp_path):
    a = write_dataset(tmp_path / "a", seed=7)
    b = write_dataset(tmp_path / "b", seed=7)
    assert (a / "auth_log.csv").read_text() == (b / "auth_log.csv").read_text()


def test_labels_cover_every_event(dataset):
    scenarios = load_labels(dataset / "labels.csv")
    labelled = set().union(*(s["event_ids"] for s in scenarios))
    parsed = parse_log_file(dataset / "auth_log.csv")
    assert labelled == {e.event_id for e in parsed.events}


def test_evaluation_matches_designed_outcomes(dataset):
    cfg = load_config()
    alerts = run_detection(parse_log_file(dataset / "auth_log.csv").events, cfg)
    result = evaluate(alerts, load_labels(dataset / "labels.csv"), list(cfg))
    errors = {(e["scenario_id"], e["rule_id"], e["outcome"]) for e in result["errors"]}
    assert errors == {("B07", "R1", "FP"), ("M08", "R1", "FN")}
    assert result["overall"]["TP"] == 9 and result["overall"]["TN"] == 69


def test_metrics_undefined_not_zero():
    m = compute_metrics(0, 0, 5, 0)
    assert m["precision"] is None and m["recall"] is None and m["f1"] is None
    assert m["false_positive_rate"] == 0.0


def test_metrics_formulae():
    m = compute_metrics(8, 2, 8, 2)
    assert m["precision"] == 0.8 and m["recall"] == 0.8 and abs(m["f1"] - 0.8) < 1e-9
    assert m["false_positive_rate"] == 0.2


def test_cli_saves_sqlite_json_csv_and_summary_is_consistent(dataset, tmp_path, capsys):
    out_db, out_json, out_csv = tmp_path / "r.db", tmp_path / "a.json", tmp_path / "a.csv"
    rc = main(["analyze", "--input", str(dataset / "auth_log.csv"), "--db", str(out_db),
               "--json", str(out_json), "--csv", str(out_csv)])
    assert rc == 0
    data = json.loads(out_json.read_text())
    with sqlite3.connect(out_db) as conn:
        n_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    with open(out_csv, newline="") as fh:
        csv_rows = list(csv.DictReader(fh))
    assert n_alerts == len(data["alerts"]) == len(csv_rows) == data["summary"]["alerts_total"] == 11
    assert n_events == data["summary"]["events_processed"] == 196


def test_cli_reports_errors_without_crashing(tmp_path, capsys):
    assert main(["analyze", "--input", str(tmp_path / "missing.csv")]) == 2
    assert "Error" in capsys.readouterr().err


def test_cli_malformed_file_is_reported_not_fatal(dataset, capsys):
    assert main(["analyze", "--input", str(dataset / "malformed_log.csv")]) == 0
    out = capsys.readouterr().out
    assert "Records rejected : 6" in out and "Blank lines: 1" in out


def test_csv_formula_injection_is_neutralized():
    assert _csv_safe("=HYPERLINK('http://evil')") == "'=HYPERLINK('http://evil')"
    assert _csv_safe("normal text") == "normal text"


def test_redaction_pseudonymizes_and_keeps_detection_working(dataset):
    parsed = parse_log_file(dataset / "auth_log.csv")
    r = Redactor(salt="test-salt")
    events = [r.redact_event(e) for e in parsed.events]
    assert not any("203.0.113" in e.source_ip or "203.0.113" in e.message for e in events)
    assert not any(e.username == "bob" for e in events)
    alerts = run_detection(events, load_config())
    assert len(alerts) == 11
    assert "bob" not in " ".join(a.reason + a.evidence_summary() for a in alerts)


def test_config_validation_rejects_bad_values():
    with pytest.raises(ConfigError):
        validate_config({"R1": {"threshold": 0, "window_seconds": 60}})
    with pytest.raises(ConfigError):
        validate_config({"R9": {}})
    with pytest.raises(ConfigError):
        validate_config({"R1": {"threshold": 5}})
    with pytest.raises(ConfigError):
        validate_config({"R1": {"threshold": 5, "window_seconds": 60, "severity": "Catastrophic"}})


def test_disabled_rule_does_not_fire(dataset):
    cfg = load_config()
    cfg["R1"]["enabled"] = False
    alerts = run_detection(parse_log_file(dataset / "auth_log.csv").events, cfg)
    assert all(a.rule_id != "R1" for a in alerts)
