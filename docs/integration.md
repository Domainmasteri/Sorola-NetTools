# Integration and rollout

**Do not enable enforcement before confirming the service is healthy and performing staging tests.** This milestone includes the service, not the live Sorola API integration.

Add to Sorola-API's Wrangler configuration while preserving all existing bindings:

```json
{
  "services": [
    { "binding": "SECURITY", "service": "sorola-security", "entrypoint": "SecurityService" }
  ]
}
```

The binding is private and the named entrypoint is separate from the public default HTTP handler. No shared tokens or public endpoints are required.

```js
const response = await env.SECURITY.fetch("https://security.internal/v1/check-url", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: targetUrl })
});
const verdict = await response.json();
```

All responses version 1; decision values in README. Treat missing or malformed response, exceptions, timeouts, version mismatch and any unexpected decision as unavailable. Never let a user supply a verdict. Do not log request/response bodies or the target URL. Backend is authoritative.

## Link shortener

- In staging, compare verdicts before **all** create/update paths, including admin links. Return a clear 400/403 for invalid/blocked URLs; 503 retry for unavailable.
- Check **again** just before serving any redirect (both soro.la and /s/ routes). A newer feed or manual rule can revoke an already-created link. Return warning/blocked page instead of redirect; do not increment redirect counts if blocked.
- Bound request JSON; rate limit before any security call. Reject loops to the service's own redirect domains; never fetch submitted destinations server-side.
- Initially do not create or expose a user URL-checking endpoint. Add an abuse notification flow with rate limits, CAPTCHA if necessary, admin-review queue and a reasoned disable/restore workflow.
- On staging, verify a known fixture is blocked, unrelated same-host fixture isn't, past links are blocked after policy change, stale feed returns 503, and redirects are not cached. Test admin changes and direct API calls as well.
- Use manual rules judiciously: exact URL before host-level block; host subtree only when justified. Exact list cannot detect new, redirected, obfuscated, or newly-weaponized content. URLhaus is malware URL intelligence, not complete phishing protection.

## Pastebin

Apply URL screening to bounded extracted HTTP(S) links in plaintext, but do not claim malware-free content or send entire text to third parties. A paste with too many links cannot receive a successful automated screening verdict; adopt an explicit limit/review policy. Existing view/raw routes must both respect any revocation record. Plaintext escaping and XSS protections remain separate.

## QR generator

Current local QR generation stays on-device. Offer **optional** URL checking only, with explicit disclosure that the URL is sent to Sorola (not to an outside provider under this initial design). Wi-Fi details, full text and other QR payloads never leave the device by default. Offline QR generation cannot be universally prevented or revoked; managed QR links can use the shortener's server-side checks.

## Operations

- Feed maintenance: two checks per hour, maximum accepted age 3 hours; no silent fail-open for unknown destinations.
- Investigate refresh failures promptly. R2 stores the current binary hash index atomically, no user URLs. Manual policy is stored privately and not synced from the public repo. Publish policy changes via authorized administrative tooling after review.
- Keep a clear record of moderation reasons, review and appeal; avoid indefinite retention of personal or sensitive material. Add abuse contact and amend site terms/privacy notice before live enforcement.
- Add a phishing-specific provider after checking licensing, cost, data processing and false-positive risks. Google Web Risk Lookup would transmit full URLs, so it is intentionally not enabled.
- Cloudflare WAF, Turnstile/rate limits and file upload budgets are complementary; they do not detect harmful content.
