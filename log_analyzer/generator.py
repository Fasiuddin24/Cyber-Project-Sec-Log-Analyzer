"""Synthetic, labelled dataset generator (no real people, systems or logs).

Every event belongs to exactly one labelled scenario. Labels are written to a
SEPARATE file so the analyzer never sees them. Some scenarios are deliberately
hard (a benign service account that looks like brute force, a slow brute force
that evades the window) so that false positives/negatives can be analysed honestly.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

HEADER = ["timestamp", "source", "event_type", "username", "source_ip", "message"]
BASE = datetime(2026, 3, 2, 0, 0, 0)
AUTH, FILES = "auth-server-01", "file-server-01"


class _Builder:
    def __init__(self):
        self.rows = []       # (timestamp, row, scenario_id)
        self.scenarios = {}  # id -> dict

    def scenario(self, sid, description, label, expected_rules=()):
        self.scenarios[sid] = {"scenario_id": sid, "description": description, "label": label,
                               "expected_rules": list(expected_rules)}

    def add(self, sid, ts, etype, user, ip, msg, source=AUTH):
        self.rows.append((ts, [ts.isoformat(), source, etype, user, ip, msg], sid))


def _at(hh, mm, ss=0):
    return BASE + timedelta(hours=hh, minutes=mm, seconds=ss)


def _failures(b, sid, start, n, step, user, ip):
    for i in range(n):
        b.add(sid, start + timedelta(seconds=i * step), "LOGIN_FAILED", user, ip,
              f"Failed password for {user} from {ip}")


def build_dataset(seed: int = 42):
    rng = random.Random(seed)
    b = _Builder()

    # ---- Benign scenarios -------------------------------------------------
    b.scenario("B01", "Normal working day: logins, file access, logouts, occasional single typo", "benign")
    users = ["alice", "bob2", "carol2", "dan", "eve", "finn", "gina", "hank"]
    for n, user in enumerate(users):
        ip = f"10.0.1.{100 + n}"
        t = _at(8, rng.randint(0, 20), rng.randint(0, 59))
        if n in (2, 5):  # one failed attempt, then success: below every threshold
            b.add("B01", t - timedelta(seconds=15), "LOGIN_FAILED", user, ip, f"Failed password for {user} from {ip}")
        b.add("B01", t, "LOGIN_SUCCESS", user, ip, f"Accepted password for {user} from {ip}")
        for _ in range(6):
            t += timedelta(minutes=rng.randint(10, 60))
            b.add("B01", t, "FILE_ACCESS", user, ip, f"Opened /shared/report_{rng.randint(1, 40)}.xlsx", FILES)
        t += timedelta(minutes=rng.randint(10, 40))
        b.add("B01", t, "LOGOUT", user, ip, f"Session closed for {user}")

    b.scenario("B02", "Two failed logins then success (below R1 and R2 thresholds)", "benign")
    _failures(b, "B02", _at(9, 15), 2, 20, "erin", "10.0.1.21")
    b.add("B02", _at(9, 15, 45), "LOGIN_SUCCESS", "erin", "10.0.1.21", "Accepted password for erin from 10.0.1.21")

    b.scenario("B03", "Four failed logins, one below the R1 threshold of 5 (boundary)", "benign")
    _failures(b, "B03", _at(10, 0), 4, 60, "frank", "10.0.1.22")

    b.scenario("B04", "Three access-denied events, one below the R5 threshold of 4 (boundary)", "benign")
    for i in range(3):
        b.add("B04", _at(10, 30, i * 30), "ACCESS_DENIED", "grace", "10.0.1.23", "Access denied to /finance/payroll", FILES)

    b.scenario("B05", "Routine group change to a non-privileged group", "benign")
    b.add("B05", _at(11, 0), "PRIVILEGE_CHANGE", "heidi", "10.0.0.5", "Account heidi added to group=developers by admin01")

    b.scenario("B06", "Five failed logins spread over 27 minutes, then a success an hour later", "benign")
    _failures(b, "B06", _at(12, 0), 5, 400, "ivan", "10.0.1.24")
    b.add("B06", _at(13, 30), "LOGIN_SUCCESS", "ivan", "10.0.1.24", "Accepted password for ivan from 10.0.1.24")

    b.scenario("B07", "Service account with an expired password retrying 5 times (benign, expected FALSE POSITIVE for R1)", "benign")
    _failures(b, "B07", _at(13, 0), 5, 25, "svc_batch", "10.0.2.10")

    # ---- Suspicious scenarios --------------------------------------------
    b.scenario("M01", "Brute force: 6 failed logins in 50 seconds", "suspicious", ["R1"])
    _failures(b, "M01", _at(14, 0), 6, 10, "bob", "203.0.113.50")

    b.scenario("M02", "Boundary: exactly 5 failed logins (threshold) in 240 seconds", "suspicious", ["R1"])
    _failures(b, "M02", _at(14, 30), 5, 60, "judy", "203.0.113.51")

    b.scenario("M03", "4 failed logins then a success from the same IP", "suspicious", ["R2"])
    _failures(b, "M03", _at(15, 0), 4, 30, "carol", "203.0.113.52")
    b.add("M03", _at(15, 2, 10), "LOGIN_SUCCESS", "carol", "203.0.113.52", "Accepted password for carol from 203.0.113.52")

    b.scenario("M04", "7 failed logins then a success (should trigger R1 and R2)", "suspicious", ["R1", "R2"])
    _failures(b, "M04", _at(15, 30), 7, 10, "mallory", "203.0.113.53")
    b.add("M04", _at(15, 31, 30), "LOGIN_SUCCESS", "mallory", "203.0.113.53", "Accepted password for mallory from 203.0.113.53")

    b.scenario("M05", "New account added to Administrators and existing account added to sudo", "suspicious", ["R3"])
    b.add("M05", _at(16, 0), "ACCOUNT_CREATED", "backdoor01", "10.0.0.5", "Account backdoor01 created group=Administrators by admin01")
    b.add("M05", _at(16, 5), "PRIVILEGE_CHANGE", "ivan", "10.0.0.5", "Account ivan added to group=sudo by admin01")

    b.scenario("M06", "60 events from one IP in 30 seconds (automated bulk access)", "suspicious", ["R4"])
    for i in range(60):
        b.add("M06", _at(16, 30) + timedelta(seconds=i // 2), "FILE_ACCESS", "svc_backup", "198.51.100.7",
              f"Read /archive/file_{i}.dat", FILES)

    b.scenario("M07", "5 access-denied events in 60 seconds", "suspicious", ["R5"])
    for i in range(5):
        b.add("M07", _at(17, 0, i * 15), "ACCESS_DENIED", "dave", "10.0.1.25", "Access denied to /hr/records", FILES)

    b.scenario("M08", "Slow brute force: 5 failures 150 s apart (EXPECTED FALSE NEGATIVE: evades the 300 s window)",
               "suspicious", ["R1"])
    _failures(b, "M08", _at(17, 30), 5, 150, "ken", "203.0.113.54")

    b.scenario("M09", "Intense brute force: 12 failed logins in 88 seconds (escalates to High)", "suspicious", ["R1"])
    _failures(b, "M09", _at(18, 0), 12, 8, "leo", "203.0.113.55")

    # Chronological output; event_id (= line number) is header line + 1-based position.
    b.rows.sort(key=lambda r: r[0])
    rows, labels_ids = [], {sid: [] for sid in b.scenarios}
    for pos, (_, row, sid) in enumerate(b.rows):
        rows.append(row)
        labels_ids[sid].append(pos + 2)
    scenarios = []
    for sid, meta in b.scenarios.items():
        meta = dict(meta)
        meta["event_ids"] = labels_ids[sid]
        scenarios.append(meta)
    return rows, scenarios


MALFORMED_SAMPLE = """timestamp,source,event_type,username,source_ip,message
2026-03-02T09:00:00,auth-server-01,LOGIN_SUCCESS,alice,10.0.1.5,Accepted password for alice

not-a-date,auth-server-01,LOGIN_FAILED,bob,10.0.1.6,Failed password
2026-03-02T09:01:00,auth-server-01,,carol,10.0.1.7,Missing event type
2026-03-02T09:02:00,auth-server-01,LOGIN_FAILED,dan,10.0.1.8,Too,many,fields,here
2026-03-02T09:03:00,auth-server-01,LOGIN_FAILED,erin,999.1.1.1,Impossible IP address
2026-03-02T09:04:00,auth-server-01,LOGIN_FAILED
,auth-server-01,LOGIN_FAILED,frank,10.0.1.9,Missing timestamp
2026-03-02T09:05:00,auth-server-01,LOGOUT,alice,10.0.1.5,Session closed
"""


def write_dataset(out_dir, seed: int = 42):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows, scenarios = build_dataset(seed)
    with open(out / "auth_log.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(HEADER)
        w.writerows(rows)
    with open(out / "labels.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["scenario_id", "description", "label", "expected_rules", "event_ids"])
        for s in scenarios:
            w.writerow([s["scenario_id"], s["description"], s["label"],
                        ";".join(s["expected_rules"]), ";".join(map(str, s["event_ids"]))])
    (out / "malformed_log.csv").write_text(MALFORMED_SAMPLE, encoding="utf-8")
    return out


def write_benchmark_log(path, n_records: int, seed: int = 1):
    """Generate n mostly-benign records for the performance test."""
    rng = random.Random(seed)
    users = [f"user{i}" for i in range(500)]
    ips = [f"10.{i // 250}.{i % 250}.{(i * 7) % 250 + 1}" for i in range(500)]
    types = ["FILE_ACCESS"] * 6 + ["LOGIN_SUCCESS"] * 2 + ["LOGOUT", "LOGIN_FAILED"]
    ts = BASE
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(HEADER)
        for _ in range(n_records):
            ts += timedelta(seconds=rng.randint(1, 4))
            i = rng.randrange(500)
            w.writerow([ts.isoformat(), AUTH, rng.choice(types), users[i], ips[i], "synthetic benchmark event"])
