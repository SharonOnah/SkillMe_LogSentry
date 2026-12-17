from dashboard_data import (
    alerts_dataframe,
    classify_ip,
    failures_by_ip,
    failures_over_time,
    summary_numbers,
)


def make(ts, user, ip, status="FAILED"):
    return {"timestamp": ts, "user": user, "ip": ip, "status": status}


def test_private_and_public_ips_are_told_apart():
    assert classify_ip("192.168.1.10") == "private"
    assert classify_ip("10.0.0.5") == "private"
    assert classify_ip("172.16.4.4") == "private"
    assert classify_ip("8.8.8.8") == "public"


def test_bad_ip_is_marked_invalid():
    assert classify_ip("999.1.1.1") == "invalid"


def test_summary_numbers_add_up():
    records = [make("2026-12-04 10:00:00", "a", "10.0.0.1"),
               make("2026-12-04 10:00:05", "a", "10.0.0.1", "SUCCESS"),
               make("2026-12-04 10:00:09", "b", "10.0.0.2")]
    alerts = [{"time": "2026-12-04 10:00:09", "ip": "10.0.0.1", "user": "a", "count": 5, "rule": "brute_force"}]
    numbers = summary_numbers(records, alerts, skipped=2)
    assert numbers == {"login_lines": 3, "successful": 1, "failed": 2,
                       "alerts": 1, "flagged_ips": 1, "skipped": 2}


def test_failures_are_grouped_by_minute_with_empty_minutes_filled():
    records = [make("2026-12-04 10:00:10", "a", "10.0.0.1"),
               make("2026-12-04 10:00:50", "a", "10.0.0.1"),
               make("2026-12-04 10:02:05", "a", "10.0.0.1")]
    frame, bucket = failures_over_time(records)
    assert bucket == "minute"
    assert list(frame["failures"]) == [2, 0, 1]


def test_long_logs_are_grouped_by_hour():
    records = [make("2026-12-04 01:00:00", "a", "10.0.0.1"),
               make("2026-12-04 20:00:00", "a", "10.0.0.1")]
    _, bucket = failures_over_time(records)
    assert bucket == "hour"


def test_no_failures_gives_an_empty_chart_table():
    frame, _ = failures_over_time([make("2026-12-04 10:00:00", "a", "10.0.0.1", "SUCCESS")])
    assert frame.empty


def test_failures_by_ip_is_sorted_and_typed():
    records = [make("2026-12-04 10:00:00", "a", "8.8.8.8"),
               make("2026-12-04 10:00:01", "a", "192.168.1.5"),
               make("2026-12-04 10:00:02", "a", "192.168.1.5")]
    frame = failures_by_ip(records)
    assert list(frame["ip"]) == ["192.168.1.5", "8.8.8.8"]
    assert list(frame["ip_type"]) == ["private", "public"]


def test_alerts_table_gets_ip_type_column():
    alerts = [{"time": "2026-12-04 10:00:09", "ip": "8.8.8.8", "user": "a", "count": 5, "rule": "brute_force"}]
    assert alerts_dataframe(alerts)["ip_type"][0] == "public"
