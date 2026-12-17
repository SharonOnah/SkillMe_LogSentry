"""LogSentry: parse authentication logs, flag suspicious logins, export alerts.

Only run this on logs you own or have written permission to analyse.
"""
import argparse
import csv
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- Settings you can change in one place ----
FAILURE_THRESHOLD = 5     # this many failures...
WINDOW_SECONDS = 120      # ...inside this many seconds gets an IP flagged
SPRAY_USER_THRESHOLD = 5  # one IP failing against this many different users
ASSUMED_YEAR = 2026       # Linux auth.log lines do not contain a year
# ----------------------------------------------

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
ALERT_FIELDS = ["time", "ip", "user", "count", "rule"]


class LogError(Exception):
    """A problem with the input or output files that the user can fix."""


# ---------- Parsers (one per log format) ----------

SIMPLE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| "
    r"user=(?P<user>\S+) \| "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \| "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

# Example: Dec  4 10:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2
AUTH_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) \S+ "
    r"sshd\[\d+\]: (?P<result>Failed|Accepted) \w+ for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)


def parse_simple_line(line):
    """Parse the Week 1 format. Return a record dictionary, or None."""
    match = SIMPLE_PATTERN.match(line)
    return match.groupdict() if match else None


def parse_auth_line(line):
    """Parse a Linux auth.log (sshd) line. Return a record dictionary, or None."""
    match = AUTH_PATTERN.match(line)
    if not match:
        return None
    try:
        when = datetime.strptime(
            f"{ASSUMED_YEAR} {match['month']} {match['day']} {match['clock']}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None
    return {
        "timestamp": when.strftime(TIME_FORMAT),
        "user": match["user"],
        "ip": match["ip"],
        "status": "FAILED" if match["result"] == "Failed" else "SUCCESS",
    }


PARSERS = {"simple": parse_simple_line, "auth": parse_auth_line}


def parse_lines(lines, log_format="simple", source="the log"):
    """Return (records, skipped_count) for an iterable of text lines.

    `source` is only used in error messages. Raise LogError if nothing usable is found.
    """
    parser = PARSERS[log_format]
    records = []
    skipped = 0
    total = 0
    for line in lines:
        total += 1
        record = parser(line.strip())
        if record:
            records.append(record)
        else:
            skipped += 1

    if total == 0:
        raise LogError(f"{source} is empty.")
    if not records:
        raise LogError(
            f"None of the {total} lines in {source} match the '{log_format}' format. "
            f"Try a different format ({', '.join(sorted(PARSERS))})."
        )
    return records, skipped


def parse_text(text, log_format="simple", source="the uploaded file"):
    """Parse log text that is already in memory (used by the dashboard upload)."""
    return parse_lines(text.splitlines(), log_format, source)


def parse_log(path, log_format="simple"):
    """Return (records, skipped_count) for a log file. Raise LogError with a helpful message."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return parse_lines(f, log_format, f"'{path}'")
    except FileNotFoundError:
        raise LogError(f"Cannot find '{path}'. Check the file name and that you are in the right folder.")
    except PermissionError:
        raise LogError(f"No permission to read '{path}'. On Linux, system logs may need sudo.")
    except IsADirectoryError:
        raise LogError(f"'{path}' is a folder, not a log file.")


# ---------- Detection ----------

def failed_events(records):
    """Failed logins as (datetime, user, ip), sorted by time."""
    events = []
    for r in records:
        if r["status"] == "FAILED":
            when = datetime.strptime(r["timestamp"], TIME_FORMAT)
            events.append((when, r["user"], r["ip"]))
    events.sort()
    return events


def count_failures_per_ip(records):
    return Counter(r["ip"] for r in records if r["status"] == "FAILED")


def make_alert(when, ip, user, count, rule):
    return {"time": when.strftime(TIME_FORMAT), "ip": ip, "user": user, "count": count, "rule": rule}


def find_bruteforce_alerts(records, threshold=FAILURE_THRESHOLD, window_seconds=WINDOW_SECONDS):
    """One alert per IP that reaches `threshold` failures inside `window_seconds`."""
    window = timedelta(seconds=window_seconds)
    by_ip = defaultdict(list)
    for when, user, ip in failed_events(records):
        by_ip[ip].append((when, user))

    alerts = []
    for ip, events in by_ip.items():
        start = 0
        for end in range(len(events)):
            while events[end][0] - events[start][0] > window:
                start += 1
            if end - start + 1 >= threshold:
                inside = events[start:end + 1]
                users = {u for _, u in inside}
                user = next(iter(users)) if len(users) == 1 else "multiple"
                alerts.append(make_alert(events[end][0], ip, user, len(inside), "brute_force"))
                break
    return alerts


def find_spraying_alerts(records, user_threshold=SPRAY_USER_THRESHOLD):
    """One alert per IP that fails against `user_threshold` different usernames."""
    seen = defaultdict(set)
    done = set()
    alerts = []
    for when, user, ip in failed_events(records):
        seen[ip].add(user)
        if ip not in done and len(seen[ip]) >= user_threshold:
            alerts.append(make_alert(when, ip, "multiple", len(seen[ip]), "password_spraying"))
            done.add(ip)
    return alerts


def build_alerts(records):
    alerts = find_bruteforce_alerts(records) + find_spraying_alerts(records)
    return sorted(alerts, key=lambda a: a["time"])


# ---------- Output ----------

def write_csv(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)


def write_json(alerts, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)


def export_alerts(alerts, outdir="."):
    csv_path = f"{outdir}/alerts.csv"
    json_path = f"{outdir}/alerts.json"
    try:
        write_csv(alerts, csv_path)
        write_json(alerts, json_path)
    except OSError as err:
        raise LogError(f"Could not write the alert files in '{outdir}': {err.strerror}")
    return csv_path, json_path


def print_table(alerts):
    if not alerts:
        print("No alerts.")
        return
    rows = [[h.upper() for h in ALERT_FIELDS]]
    rows += [[str(a[k]) for k in ALERT_FIELDS] for a in alerts]
    widths = [max(len(row[i]) for row in rows) for i in range(len(ALERT_FIELDS))]
    for n, row in enumerate(rows):
        print("  ".join(cell.ljust(w) for cell, w in zip(row, widths)))
        if n == 0:
            print("  ".join("-" * w for w in widths))


# ---------- Stretch goal: --follow ----------

def follow_log(path, log_format="simple", poll_seconds=1.0, max_polls=None):
    """Watch a log file and print an alert the first time each one fires."""
    parser = PARSERS[log_format]
    records = []
    reported = set()
    polls = 0
    try:
        f = open(path, "r", encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise LogError(f"Cannot find '{path}'. Check the file name and that you are in the right folder.")
    except PermissionError:
        raise LogError(f"No permission to read '{path}'. On Linux, system logs may need sudo.")

    with f:
        print(f"Watching {path} for new lines (press Ctrl+C to stop)...", flush=True)
        while True:
            new_lines = False
            while True:
                line = f.readline()
                if not line:
                    break
                record = parser(line.strip())
                if record:
                    records.append(record)
                    new_lines = True
            if new_lines:
                for alert in build_alerts(records):
                    key = (alert["rule"], alert["ip"])
                    if key not in reported:
                        reported.add(key)
                        print(f"ALERT {alert['time']}  {alert['rule']}  ip={alert['ip']}  "
                              f"user={alert['user']}  count={alert['count']}", flush=True)
            polls += 1
            if max_polls is not None and polls >= max_polls:
                break
            time.sleep(poll_seconds)


# ---------- Command line ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Detect repeated failed logins and export alerts.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    parser.add_argument("--format", choices=sorted(PARSERS), default="simple", dest="log_format",
                        help="log format: 'simple' (default) or 'auth' (Linux auth.log)")
    parser.add_argument("--outdir", default=".",
                        help="folder for alerts.csv and alerts.json (default: current folder)")
    parser.add_argument("--follow", action="store_true",
                        help="keep watching the file and print alerts as new lines appear")
    args = parser.parse_args(argv)

    try:
        if args.follow:
            follow_log(args.logfile, args.log_format)
            return 0

        records, skipped = parse_log(args.logfile, args.log_format)
        print(f"Read {len(records)} login lines ({skipped} other lines skipped)\n")

        print("Top 5 IPs by failed logins:")
        for ip, count in count_failures_per_ip(records).most_common(5):
            print(f"  {ip}: {count}")

        alerts = build_alerts(records)
        print(f"\nAlerts ({len(alerts)}):")
        print_table(alerts)

        csv_path, json_path = export_alerts(alerts, args.outdir)
        print(f"\nSaved {csv_path} and {json_path}")
    except LogError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
