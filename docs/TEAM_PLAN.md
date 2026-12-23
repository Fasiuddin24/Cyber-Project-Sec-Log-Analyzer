# Team plan: 2 members

**Member A = Builder (data, parser, detection rules, design/implementation write-up)**
**Member B = Analyst (storage/CLI, testing, evaluation, literature, results write-up)**

Both members must be able to explain the WHOLE system in the viva (brief, Section 20). The
"cross-review" rows exist for exactly that reason: each person reads and runs the other's work.

## Ownership
| Area   |Fasiuddin |  Waseem  |
|------  |----------|----------|
| Code   | `generator.py`, `parser.py`, `rules.py` (R1-R3), `engine.py`, `config.py` | `storage.py`, `cli.py`, `redact.py`, rules R4-R5, `evaluate.py` |
| Tests  | `tests/test_parser.py`, R1-R3 tests | R4-R5 tests, `tests/test_integration.py`, benchmark |
| Report | Ch 3 Requirements and Methodology, Ch 4 System Design, Ch 5 Implementation, Appendices | Front matter, Ch 1 Introduction, Ch 2 Literature Review, Ch 6 Testing and Results, Ch 7 Discussion, Ch 8 Conclusion, references |
| Slides | Problem/architecture, dataset, rules, implementation | Evaluation, performance, limitations, future work |
| Demo | Steps 1-4 (problem, dataset, benign run, 3 suspicious runs) | Steps 5-6 (saved output, FP/FN, metrics, limitations) |
| GitHub | Repo owner, final checks | Issues, weekly log, checking that CI passes |

## Sprint by Sprint
| Sprint | Fasiuddin |  Waseem  |
|-----|---------- |----------|
| 1 | Run `generate-data`, open `auth_log.csv` and `labels.csv`, read `parser.py`. Screenshot dataset and malformed-input run. | Collect 5-8 genuine sources (start with the brief's reference list, then NIST SP 800-92, MITRE ATT&CK brute-force technique, OWASP logging guidance). Draft Ch 1 and the scope/ethics text. |
| 2 | Read `rules.py` and `engine.py`; explain R1-R3 in your own words; confirm thresholds are justified in `RULES.md`. Draft Ch 4 (architecture diagram, schemas, rules table). | Read `storage.py`, `cli.py`, `redact.py`; run analyze with `--db/--json/--csv/--redact`; inspect the SQLite file. Take screenshots of alerts and saved output. Finish Ch 2 draft. |
| 3 | Write 3-5 extra tests of your own (e.g. IPv6, duplicate timestamps, mixed-case event types). Run `pytest`. Draft Ch 3. | Run `evaluate` and `benchmark` on your machine; record environment details. Write R4-R5 extra tests. Build the results tables (confusion matrix, per-rule metrics, timings). |
| 4 | Draft Ch 5 (tools/versions, key algorithm = `find_bursts` pseudocode, setup, config). | Draft Ch 6 (test cases, expected vs actual, metrics, sample alerts) and Ch 7 (explain B07 false positive, M08 false negative, limitations). |
| 5 | Appendices (test cases, rule config, snippets, contribution statement). **Cross-review:** read B's Ch 6-7 and check every number against `results/`. | Ch 8, abstract, final references, formatting. **Cross-review:** read A's Ch 3-5 and check every claim against the code. Both: fill `WEEKLY_LOG.md`, reproducibility checklist. |
| 6 | Build slides for your half; rehearse demo steps 1-4. | Build slides for your half; rehearse demo steps 5-6. Joint full run-through with a stopwatch, plus 5 viva questions each on the other's code. |

## Likely viva questions (practise both directions)
- Why is the window inclusive and why `>=` for the threshold?
- Why do R1 alerts not duplicate when user and IP grouping both match?
- What is the unit of analysis in evaluation, and why is recall for M08 zero?
- Why are labels kept in a separate file? Why synthetic data?
- What prevents CSV formula injection or SQL injection here?
- Name one improvement that would fix the B07 false positive.
