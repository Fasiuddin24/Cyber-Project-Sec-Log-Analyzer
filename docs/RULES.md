# Detection rules

**Conventions (apply to every rule)**
- A window is *inclusive*: events at most `window_seconds` apart share a window.
- A threshold is *met* when `count >= threshold`.
- After a burst is reported, scanning resumes after it: one continuous burst = one alert.
- If the same events are flagged under both user and IP grouping, only one alert is raised.
- Events missing the grouping field (empty username/IP) are skipped, never guessed.
- Rules use only evidence in the log. They do not infer intent.

| ID | Logic | Data used | Why it matters | Known limitation |
|----|-------|-----------|----------------|------------------|
| R1 | >= `threshold` LOGIN_FAILED for one username or one source_ip within `window_seconds` | event_type, username, source_ip, timestamp | Brute force / password spraying | Slow attacks evade the window; legitimate retries (stale passwords) cause false positives |
| R2 | LOGIN_SUCCESS preceded by >= `min_failures` LOGIN_FAILED, same username AND source_ip, within `window_seconds` | same | Possible successful guess / compromise | Needs same IP; attacker rotating IPs is missed |
| R3 | ACCOUNT_CREATED or PRIVILEGE_CHANGE whose message has `group=<name>` in `privileged_groups` (case-insensitive) | event_type, message, username | Persistence / privilege escalation | Depends on the `group=` message convention; cannot tell authorised from unauthorised changes |
| R4 | >= `threshold` events of any type from one source_ip within `window_seconds` | source_ip, timestamp | Automation, scanning, bulk access | Legitimate backups or batch jobs look identical |
| R5 | >= `threshold` ACCESS_DENIED for one username within `window_seconds` | event_type, username | Probing for resources | Misconfigured permissions cause noise |

Severity escalates to `escalated_severity` when `count >= threshold * escalate_at_multiple`.
Thresholds are chosen as documented starting points, not as universal values; tune them per environment.
