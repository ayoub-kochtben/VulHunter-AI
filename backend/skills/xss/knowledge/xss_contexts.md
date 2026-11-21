# XSS output contexts and safe handling

Cross-site scripting happens when untrusted input is placed into a page without encoding
appropriate to the output context. The context decides which characters are dangerous and which
encoding is correct.

## HTML text context
Input placed between tags (e.g. `<div>HERE</div>`). Dangerous characters: `<` `>` `&`.
Defence: HTML-entity-encode output. If `<` and `>` return unencoded, an attacker can inject new
elements.

## HTML attribute context
Input placed inside a quoted attribute (e.g. `value="HERE"`). Dangerous: the matching quote and
`&`. If the quote is not encoded the attacker closes the attribute and adds new ones, including
event handlers. Unquoted attributes are worse — whitespace alone breaks out.

## URL attribute context
Input used in `href`/`src`. Besides quote break-out, a `javascript:` URI executes script on click.
Defence: validate the scheme (allow only http/https/mailto), then attribute-encode.

## Event-handler / JavaScript context
Input inside `on*` handlers or a `<script>` block runs as code. Reflection here is almost always
exploitable. Defence: never place untrusted data in a script context; if unavoidable, JSON-encode
and use a safe sink.

## DOM-based XSS
The vulnerability is entirely client-side: a script reads a **source** the attacker controls
(`location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage`) and writes
it to a dangerous **sink** (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`,
`eval`, `setTimeout(string)`, `$(...).html()`, Angular `bypassSecurityTrust*`). A matching
source+sink pair is an indicator; the actual data flow must be reviewed.

## Content-Security-Policy
A strong CSP (no `unsafe-inline`, restricted `script-src`) can neutralise many injections even when
reflection exists. Presence of a reflection without a CSP bypass is not proof of script execution.

## Remediation summary
Context-aware output encoding; a vetted template engine with auto-escaping on; input validation as
defence-in-depth; a restrictive CSP; `HttpOnly` cookies to limit theft; trusted-types for DOM sinks.
