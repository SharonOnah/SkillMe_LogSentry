# LogSentry Dashboard (Week 4)

LogSentry reads authentication logs, flags IP addresses that look like they are guessing passwords, and now shows the results in a Streamlit dashboard. This week adds the dashboard and a written incident summary.

## Legal and ethical note

Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. Only analyse logs from systems you own or are authorised to use. All sample logs in this repo are generated, with made-up usernames. No real personal data is committed. The few public-looking IP addresses in `sample_mixed_ips.log` are arbitrary and are there only to show the colour feature.

## Features

- Upload a log file and see summary numbers: login lines, successful logins, failed logins, alerts and flagged IPs.
- A chart of failed logins over time (per minute, or per hour for logs longer than 12 hours).
- A chart of failed logins per IP address, coloured by whether the address is private or public.
- A table of flagged IPs with the time, user, count and rule, plus download buttons for `alerts.csv` and `alerts.json`.
- Sliders to change the detection rules without editing code.
- Two log formats: the simple format from Weeks 1 and 2, and Linux `auth.log` (sshd) lines.
- The command-line tool from earlier weeks still works.

## Setup

You need Python 3.10 or newer.

```
pip install -r requirements.txt
```

## Run the dashboard

```
streamlit run app.py
```

A browser tab opens at `http://localhost:8501`. In the sidebar, choose **Upload a log file** (pick the matching format) or **Use a built-in sample**.

## Screenshots

![Summary numbers and failed logins over time](screenshots/dashboard-summary.png)

![Failed logins by IP and the alerts table](screenshots/dashboard-alerts.png)

## Command-line tool

```
python logsentry.py                                       # simple format, sample_auth.log
python logsentry.py sample_linux_auth.log --format auth   # Linux auth.log format
python logsentry.py sample_linux_auth.log --format auth --follow
```

## Detection rules

| Rule | Flags an IP that... |
|------|---------------------|
| `brute_force` | has 5 or more failed logins within 120 seconds |
| `password_spraying` | fails against 5 or more different usernames |

Both thresholds and the time window can be changed with the dashboard sliders, or at the top of `logsentry.py`.

## Log formats

Simple:

```
2026-12-04 09:00:12 | user=alice | ip=192.168.1.10 | status=SUCCESS
```

Linux auth.log:

```
Dec  4 10:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2
```

Linux lines have no year, so the program assumes the year set by `ASSUMED_YEAR` in `logsentry.py`.

## Incident summary

[INCIDENT.md](INCIDENT.md) describes what happened in `sample_linux_auth.log`, with a timeline and recommendations.

## Project files

| File | Purpose |
|------|---------|
| `app.py` | The Streamlit dashboard |
| `dashboard_data.py` | Prepares the numbers, chart data and IP types for the dashboard |
| `logsentry.py` | Parsers, detection rules, exports and the command-line tool |
| `INCIDENT.md` | Incident summary for the sample log |
| `sample_linux_auth.log` | Generated Linux-format sample log |
| `sample_auth.log` | Generated simple-format sample log |
| `sample_mixed_ips.log` | Simple-format sample with some public-looking addresses |
| `test_logsentry.py`, `test_dashboard_data.py`, `test_app.py` | Tests |

## Run the tests

```
python -m pytest
```

This runs the tests from earlier weeks as well as the new ones, including a check that the dashboard loads and shows results for each sample.

## Private and public addresses (stretch goal)

Each IP address is classified with Python's `ipaddress` module. Private addresses (such as `192.168.x.x` and `10.x.x.x`) are blue and public addresses are orange. Reserved or unusual ranges are grey. The colours appear in the by-IP chart and the alerts table.

## Limitations

- It only understands sshd login lines in `auth.log`, not other services.
- It analyses a finished file. The `--follow` option exists only in the command-line tool, not the dashboard.
- Fixed thresholds can miss slow attacks and can flag busy but legitimate IPs, so they need tuning for real environments.
