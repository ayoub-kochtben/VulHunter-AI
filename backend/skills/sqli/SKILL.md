# SQLi Skill — SQL Injection Investigation

## Purpose
Detect SQL injection on an **authorized** target by observing the application's reaction to
syntax-breaking and truth-value inputs. The skill is a **detector**, not an exploit tool: it never
reads table data, never uses UNION extraction, never uses stacked queries, and never writes or
deletes data.

## Methodology (per parameter)
1. **Baseline**: send the original value, record status, length, timing and any error text.
2. **Error-based**: append a single syntax-breaking character. If a DBMS error appears that was
   **not** in the baseline, re-send with the quote balanced. If the error clears → the input is
   being parsed as SQL (**strong**); if it persists → **medium**.
3. **Boolean-based**: only if the baseline is stable (≥0.98 self-similarity). Send a condition
   that is logically true and one that is logically false. If "true" matches the baseline and
   "false" differs, reproducibly (twice) → **strong**.
4. **Time-based** (opt-in): send a DBMS-specific delay payload; confirm the response slows to the
   expected delay and that the baseline was fast, reproduced twice → **medium** (timing is
   load-sensitive).

Probe templates live in `rules/rules.json` under `probes` so they can be tuned without code
changes.

## DBMS fingerprinting
Error signatures for MySQL/MariaDB, PostgreSQL, MS SQL Server, Oracle and SQLite are matched to
name the backend. These signatures are public and widely used by open-source scanners.

## Evidence levels
- **strong** — error appears only on syntax break and clears when balanced, OR reproducible
  boolean differential against a stable baseline.
- **medium** — error persists after balancing, OR reproducible time delay.
- **weak** — status-code change on a quote with no SQL error text.
- **confirmed** requires strong, reproduced evidence. Time-based alone stays medium.

## False-positive prevention
See `rules/rules.json`. Baseline must be stable; only count errors absent from the baseline;
require differentials to reproduce; a 5xx on a quote is not proof.

## Safety
Active testing requires explicit authorization. Payloads are limited to altering a WHERE-clause
truth value or causing a syntax error. No data exfiltration or modification is performed.

## Additional techniques (v2)
- **Authentication bypass (SQL & NoSQL)**: on login-like endpoints (password forms, or a declared
  `login_url`), a wrong-credentials baseline is established, then SQL tautologies and a NoSQL
  operator object (`{"$ne": null}`) are tried in the identifier/password fields. A finding is raised
  only when valid-format wrong credentials are rejected **and** a payload produces an authenticated
  response (token / auth markers / session cookie). Enabled by `auth_bypass` (default on).
- **UNION column-count fingerprint**: when a parameter already looks injectable, `ORDER BY n` is
  probed with increasing `n` to reveal how many columns the query exposes. **Detection/fingerprint
  only — no table data is read or extracted.** Enabled by `union_fingerprint` (default on).
