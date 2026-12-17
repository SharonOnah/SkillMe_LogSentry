# Incident Summary: Repeated Failed Logins on a Linux Server
 
**Source:** `sample_linux_auth.log` (generated sample data; all users and addresses are made up, so this is a simulated incident)
**Period covered:** 2026-12-04, 09:03 to 12:01
**Detected by:** LogSentry (rules: 5 or more failures within 120 seconds; 5 or more different usernames from one IP)
 
## What happened
 
Three internal addresses produced failed SSH logins that were not normal user mistakes. Two of them triggered alerts and one did not.
 
- **192.168.1.150** tried the username `admin` seven times in 69 seconds. `admin` is not a real account on this server, so this looks like an automated brute-force attempt using a common default name. It triggered a `brute_force` alert.
- **192.168.1.180** tried six different usernames once each in 100 seconds (`alice`, `bob`, `carol`, `dave`, `erin`, `frank`). Four of these are real accounts. Trying many accounts with few attempts each is password spraying. It triggered both a `password_spraying` alert and a `brute_force` alert.
- **192.168.1.99** failed against `bob` five times, but spread across an hour (one attempt every 15 minutes). This stayed under the time-window rule, so **no alert fired**. It may be a slow guessing attack or a user with a wrong saved password.
 
Two other single failures (`carol` at 09:31 and `dave` at 10:02) look like normal typing mistakes.
 
## Timeline
 
| Time | Event |
|------|-------|
| 09:03 | First successful login in the log. Normal activity begins. |
| 09:31 | One failed login for `carol` from 192.168.1.23 (normal mistake). |
| 10:00 | 192.168.1.99 begins failing against `bob`, one attempt every 15 minutes. |
| 10:02 | One failed login for `dave` from 192.168.1.45 (normal mistake). |
| 11:00:00 | 192.168.1.99 makes its fifth and last failed attempt against `bob` (spread over an hour, not flagged). |
| 11:00:00 | 192.168.1.150 starts trying the username `admin`. |
| 11:00:41 | Fifth failure from 192.168.1.150. **Brute-force alert.** |
| 11:01:09 | 192.168.1.150 makes its seventh and last attempt. |
| 12:00:00 | 192.168.1.180 starts trying different usernames. |
| 12:01:20 | Fifth different username from 192.168.1.180. **Password-spraying and brute-force alerts.** |
| 12:01:40 | 192.168.1.180 tries its sixth username (`frank`). End of the log. |
 
## Impact
 
- None of the three suspicious addresses logged in successfully. All 14 successful logins in the log belong to `alice`, `bob`, `carol` and `dave`, and none came from the flagged addresses.
- No evidence of a compromised account in this log.
- This is only one log. It cannot show what happened on other systems or whether any later attempts succeeded.
 
## Recommendations
 
1. **Lock out or block repeat offenders automatically.** A tool such as fail2ban, or an account lockout policy, would have blocked 192.168.1.150 within seconds instead of after seven attempts.
2. **Limit connection attempts per address.** Rate limiting on the firewall or SSH service slows guessing so much that spraying and brute force stop being practical.
3. **Stop depending on passwords for SSH.** Require key-based login, and add multi-factor authentication where possible. Guessed passwords then no longer work.
4. **Reduce what attackers can reach.** Disable direct root login, remove default account names such as `admin`, and allow SSH only from trusted addresses or through a VPN.
5. **Add a slower detection rule.** The activity from 192.168.1.99 shows that the 120-second window misses slow attacks. A second rule, for example 5 failures against one account within 2 hours, would catch it.
 
