# Data dictionary

## Input log (`auth_log.csv`) - synthetic
| Field | Type | Required | Description |
|-------|------|----------|-------------|
| timestamp | ISO-8601 text | Yes | Event time; timezone-aware values are converted to UTC |
| source | text | No | Emitting system, e.g. `auth-server-01` |
| event_type | text | Yes | LOGIN_SUCCESS, LOGIN_FAILED, LOGOUT, ACCOUNT_CREATED, PRIVILEGE_CHANGE, ACCESS_DENIED, FILE_ACCESS (upper-cased on read) |
| username | text | No | Account involved (affected account for privilege events) |
| source_ip | IPv4/IPv6 | No | Validated; invalid values reject the row |
| message | text | No | Free text. Privilege events carry `group=<name>` |

`event_id` = line number in the input file (header is line 1). Fields are truncated to 1000 characters
and control characters are removed.

## Labels (`labels.csv`) - kept separate so the analyzer never sees them
`scenario_id, description, label (benign|suspicious), expected_rules (;-separated), event_ids (;-separated)`.
Every event belongs to exactly one scenario.

## Alert schema
`alert_id, timestamp, rule_id, rule_name, severity, affected_entity, reason, evidence_event_ids, evidence_summary`

## SQLite tables
`events`, `alerts`, `run_summary` (recreated on every run, so repeated runs are identical).

## Malformed-record handling
Rejected with a line number and reason (bad timestamp, missing event_type/timestamp, wrong field count,
invalid IP); counted in the summary; processing continues. A missing required header or empty file is fatal.
