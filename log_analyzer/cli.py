"""Command-line interface.

  python -m log_analyzer generate-data --out-dir data/sample
  python -m log_analyzer analyze  --input data/sample/auth_log.csv --db output/results.db
  python -m log_analyzer evaluate --input data/sample/auth_log.csv --labels data/sample/labels.csv
  python -m log_analyzer benchmark --sizes 1000 10000 100000
"""
import argparse
import json
import platform
import sys
import tempfile
import time
from pathlib import Path

from . import __version__
from .config import ConfigError, load_config
from .engine import run_detection, summarize
from .evaluate import evaluate, fmt, load_labels
from .generator import write_benchmark_log, write_dataset
from .parser import ParserError, parse_log_file
from .redact import Redactor
from .storage import save_alerts_csv, save_alerts_json, save_sqlite


def _analyze(input_path, config, redact=False):
    parsed = parse_log_file(input_path)
    events = parsed.events
    if redact:
        redactor = Redactor()
        events = [redactor.redact_event(e) for e in events]
    alerts = run_detection(events, config)
    summary = summarize(len(events), len(parsed.rejected), parsed.blank_lines, alerts)
    return parsed, events, alerts, summary


def _print_summary(summary, rejected):
    print("\n=== Analysis summary ===")
    print(f"Events processed : {summary['events_processed']}")
    print(f"Records rejected : {summary['records_rejected']}   Blank lines: {summary['blank_lines']}")
    print(f"Alerts generated : {summary['alerts_total']}")
    for sev, n in summary["alerts_by_severity"].items():
        print(f"  severity {sev:<8}: {n}")
    for rule, n in summary["alerts_by_rule"].items():
        print(f"  rule     {rule:<8}: {n}")
    if rejected:
        print("\nRejected records (line: reason):")
        for r in rejected[:20]:
            print(f"  line {r.line_number}: {r.reason}")
        if len(rejected) > 20:
            print(f"  ... and {len(rejected) - 20} more")


def cmd_analyze(args):
    config = load_config(args.config)
    start = time.perf_counter()
    parsed, events, alerts, summary = _analyze(args.input, config, args.redact)
    elapsed = time.perf_counter() - start
    for a in alerts:
        print(f"[{a.severity.upper():<6}] {a.alert_id} {a.rule_id} {a.timestamp.isoformat()} "
              f"{a.affected_entity}\n         {a.reason}\n         evidence: lines {a.evidence_event_ids}")
    _print_summary(summary, parsed.rejected)
    print(f"Processing time  : {elapsed:.4f} s")
    if args.db:
        save_sqlite(args.db, events, alerts, summary, Path(args.input).name)
        print(f"Saved SQLite     : {args.db}")
    if args.json:
        save_alerts_json(args.json, alerts, summary)
        print(f"Saved JSON       : {args.json}")
    if args.csv:
        save_alerts_csv(args.csv, alerts)
        print(f"Saved CSV        : {args.csv}")
    return 0


def cmd_evaluate(args):
    config = load_config(args.config)
    _, _, alerts, summary = _analyze(args.input, config)
    scenarios = load_labels(args.labels)
    rule_ids = [r for r, p in config.items() if p.get("enabled", True)]
    result = evaluate(alerts, scenarios, rule_ids)
    print(f"Unit of analysis: {result['unit_of_analysis']}  |  scenarios: {result['scenarios']}  |  alerts: {len(alerts)}")
    print(f"\n{'Rule':<8}{'TP':>4}{'FP':>4}{'TN':>4}{'FN':>4}{'Prec':>11}{'Recall':>11}{'F1':>11}{'FPR':>11}")
    rows = list(result["per_rule"].items()) + [("OVERALL", result["overall"])]
    for name, m in rows:
        print(f"{name:<8}{m['TP']:>4}{m['FP']:>4}{m['TN']:>4}{m['FN']:>4}"
              f"{fmt(m['precision']):>11}{fmt(m['recall']):>11}{fmt(m['f1']):>11}{fmt(m['false_positive_rate']):>11}")
    print("\nMisclassified (scenario, rule) pairs:")
    for e in result["errors"] or []:
        print(f"  {e['outcome']}  {e['rule_id']}  {e['scenario_id']}: {e['description']}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"\nSaved evaluation : {args.out}")
    return 0


def cmd_benchmark(args):
    config = load_config(args.config)
    print(f"Environment: Python {platform.python_version()} | {platform.system()} {platform.release()} | "
          f"{platform.machine()} | log_analyzer {__version__}")
    print(f"{'Records':>10}{'Parse+detect (s)':>20}{'Records/s':>14}{'Alerts':>9}")
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for n in args.sizes:
            path = Path(tmp) / f"bench_{n}.csv"
            write_benchmark_log(path, n)
            times = []
            alerts_n = 0
            for _ in range(args.repeats):
                t0 = time.perf_counter()
                _, _, alerts, _ = _analyze(path, config)
                times.append(time.perf_counter() - t0)
                alerts_n = len(alerts)
            best = min(times)
            results.append({"records": n, "seconds": best, "records_per_second": n / best, "alerts": alerts_n})
            print(f"{n:>10}{best:>20.4f}{n / best:>14.0f}{alerts_n:>9}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"python": platform.python_version(), "platform": platform.platform(),
                       "repeats": args.repeats, "results": results}, fh, indent=2)
        print(f"Saved benchmark  : {args.out}")
    return 0


def cmd_generate(args):
    out = write_dataset(args.out_dir, args.seed)
    print(f"Wrote auth_log.csv, labels.csv, malformed_log.csv to {out} (seed={args.seed})")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="log_analyzer", description="Security Log Analyzer and Automated Alert System")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="Parse a log, run detection rules, save alerts")
    a.add_argument("--input", required=True, help="Path to a .csv log file")
    a.add_argument("--config", help="Rule configuration JSON (default: built-in defaults)")
    a.add_argument("--db", help="SQLite output path")
    a.add_argument("--json", help="JSON alert export path")
    a.add_argument("--csv", help="CSV alert export path")
    a.add_argument("--redact", action="store_true", help="Pseudonymize usernames/IPs (set LOG_ANALYZER_SALT)")
    a.set_defaults(func=cmd_analyze)

    e = sub.add_parser("evaluate", help="Compare alerts with labelled scenarios and compute metrics")
    e.add_argument("--input", required=True)
    e.add_argument("--labels", required=True)
    e.add_argument("--config")
    e.add_argument("--out", help="Save metrics as JSON")
    e.set_defaults(func=cmd_evaluate)

    b = sub.add_parser("benchmark", help="Measure processing time for different input sizes")
    b.add_argument("--sizes", type=int, nargs="+", default=[1000, 10000, 100000])
    b.add_argument("--repeats", type=int, default=3)
    b.add_argument("--config")
    b.add_argument("--out")
    b.set_defaults(func=cmd_benchmark)

    g = sub.add_parser("generate-data", help="Create the synthetic labelled dataset")
    g.add_argument("--out-dir", default="data/sample")
    g.add_argument("--seed", type=int, default=42)
    g.set_defaults(func=cmd_generate)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ParserError, ConfigError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
