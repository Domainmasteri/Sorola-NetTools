# Sorola Security

Private abuse-prevention service for Sorola's shared links, pastes and file uploads. Not a public web tool. SocialTrace is out of scope.

## Current milestone (0.1)

- Strict HTTP(S) URL parsing, IDN normalization, rejection of IP literals and credentials.
- Local SHA-256 index of URLhaus exact URLs. Scheduled refresh twice an hour; no user URL is transmitted to the provider.
- Private R2 manual policy for exact URLs, exact or subtree host rules and SHA-256 denies.
- Verifiable freshness and atomic conditional replacement; old known hits still block, stale/missing data never returns a negative verdict as valid.
- Private named Worker service binding. Public/default fetch always returns 404.
- Hash denials only — **not a file scanner**. No actual file or paste content is sent to external services.
- Tests use synthetic URLs and an in-memory R2 double; no actual threat content or provider API requests.
- Not yet connected to production API routes. No claim that a link or file is safe.

## Setup

1. Create a private R2 bucket named `sorola-security-data`. Do not enable r2.dev or a custom domain.
2. Upload `config/policy.example.json` as `policy/v1.json` in the private bucket. Real manual rules must stay in the private bucket, never this public repository.
3. Deploy with Wrangler (a current supported version): `npx wrangler deploy`. The built-in public endpoint and preview URLs are disabled.
4. Sign in at [URLhaus](https://urlhaus.abuse.ch/api/), verify that the terms and fair-use conditions cover your use, obtain the Auth-Key and copy your actual **plain-text URL list** download URL from the authenticated dashboard. Set the complete URL as the Worker secret `URLHAUS_FEED_URL` using `npx wrangler secret put URLHAUS_FEED_URL`. Never commit or log it. Do not use the CSV feed. The provider may require a commercial subscription depending on use.
5. Wait for the scheduled refresh; inspect sanitized logs and check the health endpoint through a private bound test Worker. Empty, oversized, malformed or unexpectedly shrinking feeds do not overwrite the previous valid snapshot. A persistent shrink requires investigation before deliberately replacing the snapshot.
6. Run `npm run check && npm test` before deployment. Tests are Node compatibility tests, not proof of Cloudflare deployed behavior; perform the smoke tests in [integration](docs/integration.md) before enforcement.

Provider docs: [URLhaus](https://urlhaus.abuse.ch/api/), [R2 API](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/), [Service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/).

## Verdicts (v1)

| decision | meaning |
| --- | --- |
| `blocked` | Matched a known or manually blocked item. |
| `no_known_threat` | URL absent from current exact URL list and manual rules. Not proof of safety. |
| `invalid` | Invalid or disallowed input. |
| `unavailable` | Cannot make a reliable determination, including stale data. |
| `unverified` | No hash deny match; actual file scan still mandatory. |

No per-user request logs, user URL cache, file uploads, external lookups, AI or public administration routes are implemented. The cron sends only a fixed provider request and writes feed hashes, counts and timestamps. Traces are disabled intentionally to prevent credential-bearing provider URLs being captured; invocation logs are disabled for the same privacy reason. Only sanitized operational messages are logged.

See [integration plan](docs/integration.md) and [file moderation design](docs/file-quarantine.md).
