# XSS Skill — Cross-Site Scripting Investigation

## Purpose
Investigate reflected, stored and DOM-based XSS on an **authorized** target by observing how
user-controlled input is reflected and in which HTML/JS context. The skill never executes a
real script payload against the target; it uses inert canary markers and re-parses the response.

## Methodology
1. **Passive pass** (no input sent): for every page already fetched during discovery, inspect
   scripts for DOM `source → sink` patterns, note missing CSP, and flag existing parameter values
   that are reflected in HTML.
2. **Injection points**: collect GET query parameters, form fields (and optional POST fields),
   and any extra parameters the analyst supplies.
3. **Reflection probe**: send a unique alphanumeric marker. If it is not reflected verbatim, stop.
4. **Context classification**: re-parse the response to learn where the marker lands — HTML text,
   attribute, URL attribute, event-handler attribute, `<script>`, or HTML comment.
5. **Context probe**: send the marker wrapped with the characters needed to break out of that
   context plus an inert custom element `<vhXXXXx>`. Re-parse: if the element becomes a real node,
   `<`/`>` are not encoded → **strong** evidence. If only break-out characters survive in a
   dangerous context → **medium**. If everything is encoded → **negative**.

## Evidence levels
- **strong** — injected inert element parsed as HTML (unencoded `<` `>`), reflection reproduced.
- **medium** — context-breaking characters survive unencoded in attribute/script context.
- **weak** — encoded reflection, non-HTML reflection, or static DOM source/sink pattern.
- A finding is only **confirmed** with strong evidence, after accounting for CSP, and with a
  manual browser check noted. A similar public report is never, by itself, proof.

## Context → what matters
- **HTML text**: `<` and `>` must be encoded; if not, element injection is possible.
- **Attribute (quoted)**: the matching quote must be encoded or the attacker breaks out.
- **URL attribute** (`href`/`src`): `javascript:` URIs and unencoded quotes are dangerous.
- **Event handler** (`on*`): reflection here is almost always dangerous.
- **`<script>` block**: quotes, `</script>` and newlines decide exploitability.

## False-positive prevention
See `rules/rules.json` → `false_positive_rules`. Key points: verbatim unique-marker reflection
required; JSON/plain-text reflection downgraded; CSP considered before claiming execution; DOM
matches are indicators needing manual data-flow review.

## Safety
Active probing requires explicit authorization on the target. Stored-XSS probing (which persists
data) is gated behind `allow_stored` and intended for local labs only.

## Additional techniques (v2)
- **Stored XSS**: an inert marker element is submitted through POST forms, then a set of render
  pages (the base URL + discovered GET endpoints) is re-fetched to check whether the marker
  **persists and parses as real HTML**. Because it writes data, it runs automatically only on
  `local` targets, or elsewhere when `allow_stored` is set. Encoded-but-persisted input is recorded
  as a negative (stored safely).
- **Real-browser execution confirmation (Playwright)**: suspected injection points and declared
  `dom_urls` (SPA/DOM routes with a `{xss}` placeholder) are replayed in headless Chromium with
  context-aware payloads carrying a unique token. If the token returns via a captured dialog,
  console or `window.name`, injected JavaScript **actually executed** → the finding is upgraded to
  **confirmed `xss_executed_browser`** (covers DOM-based XSS that a server response cannot prove).
  Dialogs are captured programmatically, so nothing blocks. Enabled by `browser_verify` (default on
  when Playwright is installed); the system still works without it.
