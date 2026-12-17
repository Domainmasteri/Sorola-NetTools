# File quarantine — next milestone, not implemented

Both upload paths in Sorola-API (legacy multipart form and chunked R2 multipart up to 512 MiB) currently publish a file once storage succeeds. A hash lookup alone cannot establish that an upload is acceptable.

## Proposed state machine

`uploading → pending_scan → scanning → released | blocked | unscannable`

Only `released` with a successful scan of the exact immutable R2 version is eligible for download. Administrative actions and expired/deleted objects are additional terminal restrictions. The API must enforce the database record at every GET/HEAD/range download; no direct public R2 URLs. Unknown state/errors fail closed for newly uploaded objects.

1. Store the bytes in private quarantine R2; create/update metadata and a pending scan row. Reserve upload bytes and cap per-user/IP concurrent uploads before accepting chunks.
2. Enqueue only an opaque file ID/version (no names or contents in queue or logs). Reconcile pending work on schedule; retries are idempotent and duplicate jobs don't publish unscanned bytes.
3. An isolated scanner pulls the exact R2 object, streams whole bytes through SHA-256 and ClamAV (no public VirusTotal submission). Restrict scanner network, credentials, temporary storage, execution and archive limits. Scan engine, signature update health and resource quotas must be measured before production.
4. Reject known hash deny matches and malware positives. Treat stale definitions, partial/truncated scan, archive bomb/limit, encryption/password-protected archives, timeout, scanner errors and unsupported formats as unscannable. Do not mark them released. Do not rely on declared client MIME type.
5. Commit the result bound to the exact version, with compare-and-set state transitions; release only if complete and the version hasn't changed. Use a short-lived status token for uploader polling with non-enumerable IDs.
6. Only released files return a download response, with attachment, safe filename and no-sniff. Use private/no-store caching and check revocation before downloads. Allow human review for possible false positives while never silently bypassing incomplete scans.
7. Purge expired quarantine and abandoned uploads, including multipart aborts. Set limited retention and isolate reviewer access. Existing files require a documented migration/scan strategy; don't label them retrospectively as verified.

## Deployment prerequisites

An isolated scanner capable of scanning 512 MiB and bounded decompression is required. Cloudflare Workers' JS memory is not suitable for buffering such uploads. Evaluate a container/private scanning service, queue delivery, signature updates, CPU/disk limits and ongoing cost. Prove real end-to-end behavior using harmless standard antivirus test fixtures in staging and verified clean fixtures; test interrupted jobs, mismatched versions, concurrent moderation, encrypted and oversized archives and failure paths before enabling.

ClamAV is only one control; no scanner covers every kind of harmful/illegal material. Reporting and review, request budgets, prevention of automated distribution, revocation and legal assessment remain necessary. Do not upload private user files to external scanners or AI by default.
