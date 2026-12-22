# Cyber-Project-Sec-Log-Analyzer
This is a cyber security semester project of UMT Lahore students of BSIT 6th semester. \
## Members:
Syed Fasiuddin (S2024105024) \
Waseem Nasir (S2024105061)

# Security Log Analyzer and Automated Alert System

A rule-based security log analyzer written in Python (standard library only). It parses a
documented CSV log format, applies five transparent detection rules, generates alerts with
severity and supporting evidence, stores results in SQLite/JSON/CSV, and evaluates detection
quality against a labelled **synthetic** dataset.

> Educational prototype. Alerts are *indicators for analyst review*, not proof of an attack.
> No real logs, personal data or live systems are used.

## Quick start (Python 3.10+)
```bash
git clone <your-repo-url> && cd security-log-analyzer
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt                          # only pytest, for testing

python -m log_analyzer generate-data --out-dir data/sample          # (re)create dataset
python -m log_analyzer analyze --input data/sample/auth_log.csv \
       --config config/rules.json --db output/results.db --json output/alerts.json --csv output/alerts.csv
python -m log_analyzer analyze --input data/sample/malformed_log.csv   # malformed-input handling
python -m log_analyzer evaluate --input data/sample/auth_log.csv --labels data/sample/labels.csv
python -m log_analyzer benchmark --sizes 1000 10000 100000 --out output/benchmark.json
python -m pytest -q                                                    # run all tests
```

## Detection rules (thresholds in `config/rules.json`)
| ID | Rule | Default | Severity |
|----|------|---------|----------|
| R1 | Repeated failed logins (one user or one IP) | >=5 in 300 s | Medium; High at >=10 |
| R2 | Successful login after failures (same user + IP) | >=3 failures in prior 300 s | High |
| R3 | Privileged account change (`group=` in privileged list) | any | High |
| R4 | Unusual volume from one IP | >=50 events in 60 s | Medium; High at >=100 |
| R5 | Repeated access denied (one user) | >=4 in 120 s | Low; Medium at >=8 |

Details and window semantics: `docs/RULES.md`. Log fields: `docs/DATA_DICTIONARY.md`.

## Project layout
```
log_analyzer/   parser.py rules.py engine.py storage.py evaluate.py redact.py generator.py cli.py config.py models.py
config/         rules.json (thresholds)
data/sample/    auth_log.csv  labels.csv  malformed_log.csv   (synthetic, seed 42)
tests/          pytest suite (parser, rules, integration)
results/        saved outputs from the reference run (alerts, evaluation, benchmark)
docs/           TEAM_PLAN, RULES, DATA_DICTIONARY, GITHUB_SETUP, WEEKLY_LOG
```

## Security and ethics safeguards
Synthetic data only; input path/extension/size validation; control-character stripping; log text is
never executed; parameterized SQL; CSV formula-injection neutralization; optional pseudonymization
(`--redact`, salt from `LOG_ANALYZER_SALT`); no network access; no secrets in the repository.

## Known limitations
Rules are threshold-based, so a slow brute force (scenario M08) evades R1, and a benign service
account retrying a stale password (scenario B07) triggers R1. Evaluation uses a small synthetic
dataset designed by the authors, so metrics demonstrate behaviour, not real-world accuracy.
