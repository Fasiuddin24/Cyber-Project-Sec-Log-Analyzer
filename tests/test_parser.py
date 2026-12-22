import pytest

from log_analyzer.parser import ParserError, parse_log_file, parse_timestamp


def write(tmp_path, text, name="log.csv"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


HEADER = "timestamp,source,event_type,username,source_ip,message\n"


def test_valid_rows_are_normalized(tmp_path):
    p = write(tmp_path, HEADER + "2026-03-02T09:00:00,auth,login_failed,bob,10.0.0.1,Failed password\n")
    r = parse_log_file(p)
    assert len(r.events) == 1 and not r.rejected
    e = r.events[0]

def test_malformed_rows_are_rejected_not_fatal(tmp_path):
    body = (HEADER +
            "not-a-date,a,LOGIN_FAILED,bob,10.0.0.1,m\n"          # invalid timestamp
            "2026-03-02T09:00:00,a,,bob,10.0.0.1,m\n"              # missing event_type
            "2026-03-02T09:00:00,a,LOGIN_FAILED,bob,999.9.9.9,m\n"  # invalid IP
            "2026-03-02T09:00:00,a,LOGIN_FAILED\n"                  # too few fields
            "\n"                                                    # blank
            "2026-03-02T09:00:00,a,LOGOUT,bob,10.0.0.1,ok\n")
    r = parse_log_file(write(tmp_path, body))
    assert len(r.events) == 1
    assert len(r.rejected) == 4
    assert r.blank_lines == 1
    reasons = " ".join(x.reason for x in r.rejected)
    assert "timestamp" in reasons and "event_type" in reasons and "source_ip" in reasons


def test_missing_required_header_is_fatal(tmp_path):
    with pytest.raises(ParserError):
        parse_log_file(write(tmp_path, "foo,bar\n1,2\n"))


def test_empty_file_is_fatal(tmp_path):
    with pytest.raises(ParserError):
        parse_log_file(write(tmp_path, ""))


def test_wrong_extension_and_missing_file(tmp_path):
    with pytest.raises(ParserError):
        parse_log_file(write(tmp_path, HEADER, name="log.txt"))
    with pytest.raises(ParserError):
        parse_log_file(tmp_path / "nope.csv")


def test_control_characters_are_stripped(tmp_path):
    p = write(tmp_path, HEADER + "2026-03-02T09:00:00,a,LOGOUT,bo\x07b,10.0.0.1,hi\n")
    assert parse_log_file(p).events[0].username == "bob"


def test_timezone_aware_timestamps_become_utc():
    assert parse_timestamp("2026-03-02T10:00:00+02:00").hour == 8
    assert parse_timestamp("2026-03-02T10:00:00Z").hour == 10


def test_log_content_is_never_executed(tmp_path):
    payload = "__import__('os').system('echo pwned')"
    p = write(tmp_path, HEADER + f"2026-03-02T09:00:00,a,LOGOUT,bob,10.0.0.1,{payload}\n")
    assert parse_log_file(p).events[0].message == payload  # stored as inert text
