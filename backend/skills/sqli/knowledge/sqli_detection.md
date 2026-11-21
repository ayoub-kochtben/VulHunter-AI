# SQL injection: detection logic and remediation

SQL injection occurs when untrusted input is concatenated into a SQL statement so that the input
changes the statement's structure instead of being treated purely as data.

## Detection signals (non-destructive)
- **Error-based**: a syntax-breaking character makes the database raise an error that leaks through
  the application. The error naming a specific engine (MySQL, PostgreSQL, MS SQL Server, Oracle,
  SQLite) also fingerprints the backend. A reliable confirmation is that the error appears with an
  unbalanced quote and disappears when the quote is balanced — showing the value is parsed as SQL.
- **Boolean-based (blind)**: when no error is shown, compare a request whose injected condition is
  always true with one whose condition is always false. If the "true" response matches the normal
  page and the "false" response differs consistently, the input is influencing the query's logic.
  A stable baseline is required, otherwise natural page variation causes false positives.
- **Time-based (blind)**: an injected conditional delay makes the response take measurably longer.
  Timing is sensitive to network and server load, so it must reproduce and the baseline must be
  fast. This signal is treated as medium confidence.

## Why detection stays safe
Confirming injection only needs to change a condition's truth value or provoke a syntax error.
Reading table contents (e.g. UNION-based extraction), running multiple statements, or modifying
data are **not** required for detection and are intentionally out of scope for this tool.

## Fingerprinting value
Knowing the DBMS focuses remediation and explains the error class, but the vulnerability and its
fix are the same regardless of engine.

## Remediation summary
- Use parameterized queries / prepared statements for every dynamic value.
- Prefer a well-used ORM or query builder that parameterizes by default.
- Validate and canonicalize input; apply least-privilege database accounts.
- Treat verbose database errors as an information leak — return generic errors to clients.
- Add a WAF as defence-in-depth, never as the primary control.
