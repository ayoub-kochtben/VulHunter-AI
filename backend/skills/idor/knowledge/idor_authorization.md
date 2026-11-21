# IDOR / Broken Object-Level Authorization

An Insecure Direct Object Reference (IDOR), also called Broken Object Level Authorization (BOLA),
occurs when an application exposes a reference to an internal object (a database id, filename, UUID)
and does not verify that the current user is allowed to act on that specific object. Authentication
may be correct while **authorization** per object is missing.

## How it is detected safely
The only reliable, safe test is a differential across identities the tester controls:
1. As the owner account, access an object that belongs to the owner and confirm success.
2. As a second account (the "attacker") and as an unauthenticated client, request the exact same
   object reference.
3. If the non-owner receives the owner's private object with a success status, authorization is
   broken. If the non-owner is denied (401/403/redirect to login), the control is working.

A string marker that appears only in the owner's private data (`contains`) makes a leak
unambiguous and avoids mistaking a shared or public page for a vulnerability.

## Reference types
- **Sequential numeric ids** (`/orders/1001`) — easiest to tamper with.
- **UUIDs / random ids** — unpredictability is *not* access control; if the id leaks (emails,
  referrers, shared links) the object is still exposed without a server-side check.
- **Indirect references via parameters** (`?account=...`, `?file=...`).

## Why it must use only test accounts
Testing IDOR means deliberately requesting "another user's" object. To stay lawful and ethical this
must be done only between accounts and resources the tester owns. Never target real third-party
accounts, and never enumerate ids broadly.

## Remediation summary
- Enforce an authorization check on every object access: "does the current principal own / may
  access this specific object?" — not just "is the user logged in?".
- Centralize access-control decisions; deny by default.
- Use references scoped to the session where possible, but treat unpredictability as defence-in-
  depth, not a substitute for a check.
- Add server-side logging/alerting on repeated denied object access.
