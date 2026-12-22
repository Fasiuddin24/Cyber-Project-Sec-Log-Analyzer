"""Parsing, validation and normalization of CSV security logs.

Expected header (order may vary, extra columns are ignored):
    timestamp,source,event_type,username,source_ip,message

Required values: timestamp, event_type. Everything else may be empty.
Malformed rows are rejected with a reason and counted; they never crash the run.
"""
import csv
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from .models import Event, RejectedRecord

EXPECTED_COLUMNS = ("timestamp", "source", "event_type", "username", "source_ip", "message")
REQUIRED_COLUMNS = ("timestamp", "event_type")
KNOWN_EVENT_TYPES = {
    "LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT", "ACCOUNT_CREATED",
    "PRIVILEGE_CHANGE", "ACCESS_DENIED", "FILE_ACCESS",
}
MAX_FIELD_LEN = 1000
MAX_INPUT_BYTES = 200 * 1024 * 1024  # 200 MB safety limit
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ParserError(Exception):
    """Fatal problem with the input file as a whole (not a single bad row)."""


@dataclass
class ParseResult:
    events: List[Event] = field(default_factory=list)
    rejected: List[RejectedRecord] = field(default_factory=list)
    blank_lines: int = 0
    unknown_event_types: int = 0

    @property
    def total_data_rows(self) -> int:
        return len(self.events) + len(self.rejected) + self.blank_lines


def validate_input_path(path) -> Path:
    """Check the path points to a regular, reasonably sized .csv file."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise ParserError(f"Input file not found or not a regular file: {p}")
    if p.suffix.lower() != ".csv":
        raise ParserError(f"Unsupported input type '{p.suffix}'. Only .csv logs are supported.")
    if p.stat().st_size > MAX_INPUT_BYTES:
        raise ParserError("Input file exceeds the 200 MB safety limit.")
    return p


def parse_timestamp(value: str) -> datetime:
    """Parse ISO-8601 text into a naive UTC datetime. Raises ValueError if invalid."""
    text = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _clean(value: str) -> str:
    return _CONTROL_CHARS.sub("", value).strip()[:MAX_FIELD_LEN]


def parse_log_file(path) -> ParseResult:
    """Parse a CSV log file into normalized Events, reporting every rejected row."""
    p = validate_input_path(path)
    result = ParseResult()
    with open(p, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            raise ParserError("Input file is empty.") from None
        except csv.Error as exc:
            raise ParserError(f"Cannot read header row: {exc}") from exc
        header = [h.strip().lower().lstrip("\ufeff") for h in header]
        missing = [c for c in REQUIRED_COLUMNS if c not in header]
        if missing:
            raise ParserError(f"Header is missing required column(s): {', '.join(missing)}")
        index = {name: header.index(name) for name in EXPECTED_COLUMNS if name in header}

        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:
                result.rejected.append(RejectedRecord(reader.line_num, f"CSV format error: {exc}"))
                continue
            line_no = reader.line_num
            if not row or all(not cell.strip() for cell in row):
                result.blank_lines += 1
                continue
            if len(row) != len(header):
                result.rejected.append(RejectedRecord(
                    line_no, f"Expected {len(header)} fields but found {len(row)}"))
                continue

            def get(name: str) -> str:
                return _clean(row[index[name]]) if name in index else ""

            ts_raw, etype = get("timestamp"), get("event_type").upper()
            if not ts_raw:
                result.rejected.append(RejectedRecord(line_no, "Missing timestamp"))
                continue
            if not etype:
                result.rejected.append(RejectedRecord(line_no, "Missing event_type"))
                continue
            try:
                ts = parse_timestamp(ts_raw)
            except ValueError:
                result.rejected.append(RejectedRecord(line_no, "Invalid timestamp format"))
                continue
            ip = get("source_ip")
            if ip:
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    result.rejected.append(RejectedRecord(line_no, "Invalid source_ip"))
                    continue
            if etype not in KNOWN_EVENT_TYPES:
                result.unknown_event_types += 1
            result.events.append(Event(
                event_id=line_no, timestamp=ts, source=get("source"), event_type=etype,
                username=get("username"), source_ip=ip, message=get("message"),
            ))
    return result
