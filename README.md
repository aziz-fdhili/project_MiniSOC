# MiniSOC

A local defensive monitoring tool for laboratory use: it reads SSH and HTTP logs, converts them into events in a common format, applies correlation rules and displays the results in a dashboard, with a SQLite history and CSV export.

## Scope of use

MiniSOC is an educational project intended for local, defensive use. An alert is a documented indication that helps decide what to check first; it does not prove that an attack succeeded. The tool installs no agent, accesses no remote machine, blocks nothing, does not respond automatically and does not collect any production data. The logs used are synthetic.

## Week 1: scoping

Current contents of the repository:

* `docs/decisions.md`: architecture choices, log formats, date normalization, data schema, severity, CSV export and sources.

Choices made:

* Local web application, in Python with Streamlit.
* SQLite database.
* SSH logs in the Debian/Ubuntu `auth.log` format and HTTP logs in the Apache/Nginx Combined format.
* Dates stored in UTC, in ISO 8601 format.
* CSV export in UTF-8.

## Next steps

Ingestion and SQLite (week 2), rules and interface (week 3), scenarios and presentation (week 4). This README will be updated at each stage.
# Parsing decisions


## 1. SSH event types and severity

| Log line contains | type | severity | Why |
|---|---|---|---|
| `Failed password for <user> from <ip>` | `ssh_failed_login` | `low` | A single failure is common (typo). It only matters when repeated, which is what rule R1 detects. |
| `Failed password for invalid user <user> from <ip>` | `ssh_failed_invalid_user` | `medium` | The username does not exist on the system, which suggests guessing. |
| `Invalid user <user> from <ip>` | `ssh_invalid_user` | `medium` | Same reason: an attempt with an unknown account. |
| `Accepted password for <user> from <ip>` | `ssh_accepted_login` | `low` | Normal activity, kept as context for the analyst. |
| Any other SSH line that parses but is not listed | `ssh_other` | `unknown` | The source does not indicate gravity, so it is marked unknown instead of guessed. |

Rule: severity describes **one event**. Alert **priority** (low / medium / high) is decided later by the rules, from thresholds reached.

## 2. HTTP event types and severity

| Status code | type | severity | Why |
|---|---|---|---|
| 200-399 | `http_request` | `low` | Successful or redirected request. |
| 400-499 | `http_client_error` | `medium` | Client error (not found, forbidden...). Isolated ones are common. |
| 500-599 | `http_server_error` | `medium` | Server-side problem, worth a look. |
| Other or missing | `http_request` | `unknown` | Status not usable. |

## 3. Dates

- Assumed year for SSH lines (syslog format has no year): **2026**, defined as one constant at the top of the parser.
- Assumed timezone for SSH lines (syslog format has no timezone): **UTC**.
- HTTP lines carry an offset (e.g. `+0000`). It is read and converted to UTC.
- Stored format in the database: UTC ISO 8601, e.g. `2026-11-16T10:15:02Z`.
- The interface will state that times are displayed in UTC.

## 4. Invalid lines

- A line that does not match any known pattern, or has an invalid IP or date, is **rejected**.
- Rejected lines are counted in `imports.rejected` and reported with line number and reason.
- A rejected line never stops the import of the other lines.

## 5. Missing values

- Missing IP: stored as `NULL`.
- Missing HTTP status code (and all SSH events): `status_code` is `NULL`.
- A dash `-` in an HTTP log means "no value".

## 6. Duplicates and re-import (to decide in step 5)

- Option A: compute a hash of the file and refuse or warn if the same hash was already imported.
- Option B: allow the re-import but keep the old events and record it as a new import.
- Chosen option: _to be filled_
- Reason: _to be filled_

## 7. Log line examples

SSH:

```
Nov 16 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2
```

| Piece | Value |
|---|---|
| month / day / time | Nov / 16 / 10:15:02 |
| user | root |
| IP | 203.0.113.5 |
| type | ssh_failed_login |

HTTP:

```
203.0.113.5 - - [16/Nov/2026:10:15:02 +0000] "GET /login HTTP/1.1" 404 512 "-" "Mozilla/5.0"
```

| Piece | Value |
|---|---|
| IP | 203.0.113.5 |
| time / offset | 16/Nov/2026:10:15:02 / +0000 |
| method / path | GET / /login |
| status | 404 |
| type | http_client_error |