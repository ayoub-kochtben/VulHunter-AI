# IDOR Skill — Insecure Direct Object Reference / BOLA

## Purpose
Detect broken object-level authorization on an **authorized** target by checking whether one test
user's private resource can be read by another test user or by an unauthenticated client. Uses
**only** test accounts and resources the analyst declares as their own.

## Prerequisites
- At least two controlled test accounts defined on the target (`test_accounts`): one "owner" and
  one "attacker" (`role: attacker`). Each carries its own `cookies`, `bearer` token or `headers`.
- A list of resource URLs owned by the owner account (`options.resources`), ideally each with a
  `contains` marker — a string that appears only in that owner's private data and so proves a leak.

## Methodology (per resource)
1. **Owner view**: fetch the resource as the owner; confirm success (status < 400). If the owner
   cannot see it, skip — there is nothing to compare.
2. **Attacker view**: fetch the same URL, unchanged, as the attacker account.
3. **Unauthenticated view**: fetch the same URL with no session.
4. **Decision**:
   - Non-owner gets a success status **and** near-identical content (or the declared `contains`
     marker) → **strong**: authorization is broken (BOLA/IDOR).
   - Non-owner gets 401/403 or a login redirect → **negative**: control enforced.
   - Anything else → **weak/inconclusive**, reported for manual review.

When no explicit resources are supplied, the skill derives candidate owner resources from
discovered URLs that contain numeric or UUID object references; results are then clearly marked as
heuristic.

## Evidence levels
- **strong** — non-owner receives the owner-private object (content match or declared marker).
- **medium** — partial leak or success status without full content match.
- **weak** — a parameter merely looks like an object reference; no authorization test performed.
- **negative** — non-owner is denied.

## False-positive prevention
See `rules/rules.json`. Only owner-private resources count (public pages are not IDOR — use a
`contains` marker); the owner must be able to access the resource first; a login/error page
returned to the attacker is a negative.

## Safety
Never access real third-party accounts. Only the analyst's own declared test accounts and
resources are used. ID enumeration (`id_probe`) is off by default and, when enabled, is limited to
a tiny declared neighbourhood — never broad brute force.

## Additional techniques (v2)
- **Bounded object-reference enumeration**: around a known owned numeric id, a **tiny declared
  neighbourhood** (`id_probe_range`, default ±3) is probed **as the attacker** to find other
  accessible object ids whose responses match the owner object's shape. Off by default (`id_probe`),
  in scope only, never broad brute force; results are reported as "potential" pending per-object
  ownership confirmation.
