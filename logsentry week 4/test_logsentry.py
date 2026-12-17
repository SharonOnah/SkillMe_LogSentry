import csv
import json

import pytest

from logsentry import (
    LogError,
    export_alerts,
    find_bruteforce_alerts,
    find_spraying_alerts,
    parse_auth_line,
    parse_log,
    parse_simple_line,
)


def make(ts, user, ip, status="FAILED"):
    return {"timestamp": ts, "user": user, "ip": ip, "status": status}


# ---- Detection rules (from Week 2) ----

def test_fast_burst_is_flagged():
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.1") for s in (0, 10, 20, 30, 40)]
    alerts = find_bruteforce_alerts(records)
    assert [a["ip"] for a in alerts] == ["10.0.0.1"]
    assert alerts[0]["rule"] == "brute_force"


def test_slow_failures_are_not_flagged():
    times = ["10:00:00", "10:15:00", "10:30:00", "10:45:00", "11:00:00"]
    records = [make(f"2026-12-04 {t}", "bob", "10.0.0.2") for t in times]
    assert find_bruteforce_alerts(records) == []


def test_threshold_can_be_changed():
    records = [make(f"2026-12-04 10:00:{s:02d}", "admin", "10.0.0.6") for s in (0, 5, 10)]
    assert find_bruteforce_alerts(records, threshold=3) != []


def test_password_spraying_is_flagged():
    users = ["a", "b", "c", "d", "e"]
    records = [make(f"2026-12-04 10:00:{i * 10:02d}", u, "10.0.0.7") for i, u in enumerate(users)]
    alerts = find_spraying_alerts(records)
    assert alerts[0]["rule"] == "password_spraying"
    assert alerts[0]["count"] == 5


# ---- Parsers (Week 3) ----

def test_simple_line_parses():
    line = "2026-12-04 09:00:12 | user=alice | ip=192.168.1.10 | status=SUCCESS"
    assert parse_simple_line(line)["user"] == "alice"


def test_auth_failed_invalid_user():
    line = "Dec  4 10:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2"
    record = parse_auth_line(line)
    assert record == {"timestamp": "2026-12-04 10:15:32", "user": "admin",
                      "ip": "192.168.1.50", "status": "FAILED"}


def test_auth_accepted_login():
    line = "Dec 14 08:01:02 ubuntu-vm sshd[99]: Accepted publickey for alice from 192.168.1.10 port 51234 ssh2"
    record = parse_auth_line(line)
    assert record["status"] == "SUCCESS"
    assert record["timestamp"] == "2026-12-14 08:01:02"


def test_auth_ignores_other_lines():
    assert parse_auth_line("Dec  4 09:05:01 ubuntu-vm CRON[2201]: session opened") is None
    assert parse_auth_line("### corrupted entry ###") is None


# ---- Error handling ----

def test_missing_file_gives_helpful_error():
    with pytest.raises(LogError, match="Cannot find"):
        parse_log("does_not_exist.log")


def test_empty_file_gives_helpful_error(tmp_path):
    empty = tmp_path / "empty.log"
    empty.write_text("")
    with pytest.raises(LogError, match="empty"):
        parse_log(str(empty))


def test_wrong_format_gives_helpful_error(tmp_path):
    f = tmp_path / "x.log"
    f.write_text("this is not a log line\nneither is this\n")
    with pytest.raises(LogError, match="format"):
        parse_log(str(f), "auth")


def test_unreadable_lines_are_skipped_not_fatal(tmp_path):
    f = tmp_path / "mixed.log"
    f.write_text("garbage\n2026-12-04 09:00:12 | user=alice | ip=192.168.1.10 | status=SUCCESS\n")
    records, skipped = parse_log(str(f))
    assert len(records) == 1 and skipped == 1


def test_binary_junk_does_not_crash(tmp_path):
    f = tmp_path / "junk.log"
    f.write_bytes(b"\xff\xfe\x00bad bytes\n2026-12-04 09:00:12 | user=alice | ip=192.168.1.10 | status=SUCCESS\n")
    records, _ = parse_log(str(f))
    assert len(records) == 1


# ---- Export ----

def test_alerts_written_to_csv_and_json(tmp_path):
    alerts = [{"time": "2026-12-04 10:00:40", "ip": "10.0.0.1", "user": "admin",
               "count": 5, "rule": "brute_force"}]
    csv_path, json_path = export_alerts(alerts, str(tmp_path))
    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["ip"] == "10.0.0.1"
    with open(json_path) as f:
        assert json.load(f)[0]["rule"] == "brute_force"
