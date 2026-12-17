# LogSentry Week 3: Real Log Formats and Alert Reports

This week extends LogSentry (Week 1 parsed logs, Week 2 detected repeated failed logins) so it can read a realistic Linux log format and export its findings.

## Legal and ethical note

Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. Only analyse logs from systems you own or are authorised to use. The sample logs in this repo are generated: all usernames are made up and all IP addresses are private (192.168.1.x). No real personal data is committed.

## What was added

- A second parser for Linux `auth.log` (sshd) lines, chosen with `--format auth`.
- Clear error messages for a missing file, an empty file, a file with the wrong format, and a file that cannot be read, instead of a traceback.
- Lines that cannot be read (including garbled bytes) are skipped and counted.
- Alerts exported to `alerts.csv` and `alerts.json` with time, IP, user, count and rule name.
- A clean summary table printed in the terminal.
- Stretch goal: `--follow` mode that watches a log file and prints alerts as new lines appear.

## Usage

```
python logsentry.py                                         # simple format, sample_auth.log
python logsentry.py sample_linux_auth.log --format auth     # Linux auth.log format
python logsentry.py sample_linux_auth.log --format auth --outdir results
python logsentry.py sample_linux_auth.log --format auth --follow
```

`--follow` keeps running until you press Ctrl+C.

Run the tests (install pytest first with `pip install pytest`):

```
python -m pytest
```

## Log formats

**simple** (Weeks 1 and 2):

```
2026-12-04 09:00:12 | user=alice | ip=192.168.1.10 | status=SUCCESS
```

**auth** (Linux sshd lines):

```
Dec  4 10:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2
Dec  4 10:16:01 ubuntu-vm sshd[1240]: Accepted publickey for alice from 192.168.1.10 port 51234 ssh2
```

Linux `auth.log` lines do not include a year, so the program assumes the year set by `ASSUMED_YEAR` at the top of `logsentry.py`.

## Detection rules

Both rules are unchanged from Week 2, and their settings are at the top of `logsentry.py`:

| Rule | Flags an IP that... |
|------|---------------------|
| `brute_force` | has 5 or more failed logins within 120 seconds |
| `password_spraying` | fails against 5 or more different usernames |

## Alert files

Each alert has these fields:

| Field | Meaning |
|-------|---------|
| `time` | when the rule was triggered |
| `ip` | the source IP address |
| `user` | the username targeted, or `multiple` if several |
| `count` | failures inside the window (brute force) or different usernames (spraying) |
| `rule` | `brute_force` or `password_spraying` |

Example `alerts.json` entry:

```json
{
  "time": "2026-12-04 11:00:41",
  "ip": "192.168.1.150",
  "user": "admin",
  "count": 5,
  "rule": "brute_force"
}
```

## Using your own logs

On Ubuntu, authentication logs are usually in `/var/log/auth.log` and need `sudo` to read. Before committing anything to GitHub, replace real usernames and IP addresses with fake ones. The `.gitignore` in this folder ignores any file named `real_*.log` to help avoid committing real logs by accident.

## Limitations

- It only understands sshd login lines in `auth.log`, not other services.
- `--follow` re-checks the whole file's records each time new lines arrive, which is fine for small logs but not designed for very large ones.
- Fixed thresholds can miss slow attacks and can flag busy but legitimate IPs, so they need tuning for real environments.
