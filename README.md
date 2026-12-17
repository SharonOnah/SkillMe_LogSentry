# LogSentry
 
LogSentry is a beginner Python project that reads authentication logs, flags suspicious login activity, and shows the results in a dashboard. It was built in weekly stages as part of a remote cybersecurity internship, and each stage lives in its own folder.
 
## Legal and ethical note
 
Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. This project only uses generated sample logs with made-up usernames. Almost all addresses are private (192.168.1.x); the few public-looking addresses in one Week 4 sample are arbitrary and only there to show the colour feature. No real personal data is committed. Only run LogSentry on logs you own or are authorised to analyse.
 
## What it can do now
 
- Parse two log formats: a simple custom format and Linux `auth.log` (sshd) lines.
- Count failed logins per IP address.
- Flag possible brute-force attacks (5 or more failures within 2 minutes).
- Flag possible password spraying (5 or more different usernames from one IP).
- Show clear error messages for missing, empty or unreadable files instead of crashing.
- Export alerts to CSV and JSON.
- Watch a log file and print alerts as new lines appear (`--follow`).
- Show everything in a Streamlit dashboard with summary numbers, charts and an alerts table, with private and public IP addresses in different colours.
- Include an incident summary with a timeline and recommendations.
 
## Repo structure
 
| Folder | What it contains |
|--------|------------------|
| [`logsentry week 1`](logsentry%20week%201) | **Parsing.** Reads a log line by line with a regular expression, extracts the timestamp, username, IP address and status, prints a summary, and skips malformed lines without crashing. |
| [`logsentry week 2`](logsentry%20week%202) | **Detection.** Counts failed logins per IP, flags brute force and password spraying with a sliding time window, makes the thresholds configurable, and adds pytest tests. |
| [`logsentry week 3`](logsentry%20week%203) | **Real log formats and alert reports.** Adds a Linux `auth.log` parser (`--format`), helpful error handling, CSV and JSON alert exports, a terminal summary table, and a `--follow` mode. |
| [`logsentry week 4`](logsentry%20week%204) | **Dashboard and incident summary.** A Streamlit dashboard with summary numbers, a failed-logins chart, a by-IP chart and a flagged-IPs table, plus [`INCIDENT.md`](logsentry%20week%204/INCIDENT.md). |
 
Each folder is a complete version of the project at that stage and has its own README with details. The latest and most complete version is in Week 4.
 
## Quick start
 
1. Open the folder for the week you want.
2. Run the command-line tool:
 
   ```
   python logsentry.py
   ```
 
3. For the Week 4 dashboard:
 
   ```
   pip install -r requirements.txt
   python -m streamlit run app.py
   ```
 
4. To run the tests (Weeks 2 to 4):
 
   ```
   pip install pytest
   python -m pytest
   ```
 
Week 3 and Week 4 can read the Linux format with `python logsentry.py sample_linux_auth.log --format auth`.
 
## Log formats
 
Simple (all weeks):
 
```
YYYY-MM-DD HH:MM:SS | user=<name> | ip=<ipv4> | status=SUCCESS|FAILED
```
 
Linux auth.log (Weeks 3 and 4):
 
```
Dec  4 10:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2
```
 
## Built with
 
- Python 3
- pandas and Streamlit (dashboard)
- pytest (tests)
 
## Limitations
 
- It only understands sshd login lines in `auth.log`, not other services.
- Fixed thresholds can miss slow attacks and can flag busy but legitimate IPs, so they need tuning for real environments.
- The dashboard analyses a finished file; only the command-line tool can follow a log live.
 
