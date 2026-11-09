# DokumenQ — HTTP API Reference

| | |
|---|---|
| Status | M1 + M2-prep shipped surface — describes implemented behavior, not design aspirations |
| Source of truth | `docs/DESIGN.md` (architecture). Where design and code differ, the code wins — deltas are flagged in [Design deltas](#9-design-deltas) |
| Scope | Reference only. Integration walkthrough is a separate M1 deliverable |
| Base URL | `DOKUMENQ_BASE_URL` in production (e.g. `https://dokumenq.ahaqqu.com`, §9 Q3); `<BASE_URL>` in examples |

All endpoints live under `/v1`. Every response body is JSON except signed-GET byte streams and the bare route-miss 404s described in [§1.3](#13-the-fail-closed-404-discipline).

---

## 1. Auth model

### 1.1 Two credential families

| Family | Endpoints | Credential | Transport |
|---|---|---|---|
| App token | `POST /v1/authorize`, `PUT/GET/DELETE /v1/documents…` | `Authorization: Bearer <app secret>` (header) | The app backend only — never a browser |
| Signed URL | `GET/PUT /v1/o/{doc_id}` | Query-string HMAC signature (no header) | Handed to the browser by the app, short-TTL |
| Admin token | `POST /v1/internal/admin/*` | `Authorization: Bearer <admin token>` + loopback peer | Operator only, private interface (§5.8) |

- **App secrets** are 256-bit base64url strings issued once at registration
  (`POST /v1/internal/admin/apps`) or rotation
  ([§5.8](#58-post-v1internaladminappsapp_idrotate--rotate-an-app-secret));
  the response body is the only plaintext that ever exists, the manifest
  stores only the SHA-256 hash and lookups go by hash, so a revoked or
  rotated-away credential never authenticates (§2.3).
  A missing or invalid bearer is a typed **401** before any document lookup —
  it leaks nothing about document existence.
- **Signed URLs** are minted by `POST /v1/authorize` and verified per request
  against the node's HMAC-SHA256 signing secret (§2.4). Verification is
  fail-closed in the order **malformed → signature → expiry → method**; a URL
  is method-scoped (a PUT URL cannot GET and vice versa), app-scoped, and
  node-scoped (§5.2). TTL is capped by `DOKUMENQ_SIGNED_URL_TTL_MAX` (≤ 300 s,
  default 120 s when the authorize request omits `ttl`).
- **Subjects are opaque** (§1): the app owns the identifier; DokumenQ stores it
  (app-token upload, `subject_kind='raw'`) or reduces it to a 16-hex
  `subject_tag` (64-bit truncated HMAC, §2.4) that rides in signed URLs and
  audit rows. Raw subjects never enter URLs, query parameters, or audit rows.

What the service never accepts: sessions, cookies, API keys outside the two
families above, or unauthenticated byte access of any kind (§5.1). The only
unauthenticated endpoints are the two probes — `GET /v1/healthz` and
`GET /v1/readyz`, which expose readiness bits, never document data — plus
the unsigned `OPTIONS` preflight, which authorizes nothing ([§3.2](#32-options-v1odoc_id--cors-preflight)).

### 1.2 Signed-URL format

```
https://<BASE_URL>/v1/o/<doc_id>?k=<kid>&m=get|put&e=<unix>&a=<app_id>&u=<subject_tag>[&c=<collection>][&s=<sha256>][&z=<size>][&t=<mime>][&jti=<nonce>]&d=inline|attachment&mac=<b64url>
```

| Param | Meaning | Signed? |
|---|---|---|
| `k` | Signing-key epoch id (`kid`, §5.12) — derived from the key material, so one kid names exactly one key | yes |
| `m` | Method scope: `get` or `put` | yes |
| `e` | Expiry, unix seconds | yes |
| `a` | Issuing `app_id` | yes |
| `u` | `subject_tag` (16 lowercase hex) | yes |
| `d` | Disposition honored by signed GETs: `inline` or `attachment` (default `attachment`) | yes |
| `c` | Optional collection label, recorded on manifest creation (signed PUT) | yes |
| `s` | Optional declared sha256 (64-hex), verified at signed-PUT completion | yes |
| `z` | Signed upload size (PUT only) — **enforced** at PUT completion: a body whose length differs is rejected | yes |
| `t` | Signed canonical mime (PUT only) — the sniff references exactly this value | yes |
| `jti` | Reserved for single-use URLs — minted as `None` in v1 (§9 Q7) | yes |
| `mac` | HMAC-SHA256 over the canonical string, base64url | — |

`mac = HMAC-SHA256(epoch_signing_secret, kid|node|doc_id|method|expiry|app_id|subject_tag[|jti][|collection][|sha256][|size][|mime]|disposition)`.
The signed `z`/`t` descriptor (amendment 1, §9.1.2) makes the authorize-time
upload intent **enforced** at completion rather than re-declared by the
browser: a PUT whose body length or sniffed type differs from the signed
descriptor is rejected (415).
Every path segment and query value is percent-encoded (RFC 3986 unreserved
set) at mint and percent-decoded at parse, so special characters cannot split
the URL; the canonical string itself is `|`-joined, and every field in it must
be non-empty, ≤ 128 bytes, `|`-free, and control-char-free (§5.2).

### 1.3 The fail-closed 404 discipline

Every no-existence-leak rejection on this API produces **one identical
response** — status `404`, body
`{"error":{"code":"not_found","message":"document not found"}}`:

- byte-path gate rejections: malformed, tampered, expired, wrong-method
  signatures; unknown, **foreign-app**, and **soft-deleted** documents (§2.3,
  §5.2);
- documents CRUD lookups (including the restore route): unknown, foreign,
  and already-deleted documents alike — never a distinct "was deleted" body
  (§6); a restore of a LIVE document answers the same 404 (nothing to
  restore — a 200 there would be an existence oracle the GET/DELETE
  surfaces deny);
- every non-routed shape under `/v1/documents` and `/v1/o` (wrong method,
  extra segments, trailing slash): the scoped fallbacks answer the same body,
  so a **route miss is byte-identical to a gated not-found** — the endpoints
  are neither a document-existence oracle nor a route-existence oracle. The
  `/v1/o` fallbacks pass the per-IP rate-limit gate first (§5.7), so a
  throttled probe answers a typed 429 instead.

The distinguishing result labels (`not_found`, `bad_signature`, `expired`,
`method_mismatch`, `malformed`, …) go to the **audit log only** (§5.5).

Outside these subtrees the default HTTP behavior applies, and it never
consults document state: unknown top-level paths answer axum's bare empty
404, and a wrong method on `/v1/authorize` answers a bare 405. Internal admin
endpoints add their own uniformity: a **non-loopback** peer gets the same bare
empty 404 the POST gate itself answers with — byte-for-byte, headers included
(any difference from a top-level route miss is only axum's app-wide
`content-length: 0` stamp on exact-size bodies, which carries no route
information) — the token is never even compared, and no audit row is written
(§5.8). The same uniformity covers wrong-method probes on every
internal admin route (they are routed through the shared method-gate builder):
off-loopback they answer the bare empty 404 — no body and **no `Allow`
header**, so the probe matches a route miss down to the headers — never axum's
route-confirming 405; loopback keeps `405` + `Allow` as the operator's
debugging hint.

---

## 2. Endpoint inventory

| Method & path | Auth | Purpose | § |
|---|---|---|---|
| `GET /v1/healthz` | none | Liveness (never checks disk) | [§5.1](#51-get-v1healthz) |
| `GET /v1/readyz` | none | Readiness incl. the §7.3 disk watermark | [§5.2](#52-get-v1readyz) |
| `POST /v1/authorize` | app token | Mint a short-TTL signed URL (reserves quota for PUT intents) | [§4.1](#41-post-v1authorize--mint-a-signed-url) |
| `PUT /v1/documents` | app token | Server-side multipart upload (adapter path) | [§4.2](#42-put-v1documents--server-side-upload) |
| `GET /v1/documents` | app token | List (cursor pagination) | [§4.3](#43-get-v1documents--list) |
| `GET /v1/documents/{doc_id}` | app token | Document metadata | [§4.4](#44-get-v1documentsdoc_id--metadata) |
| `DELETE /v1/documents/{doc_id}` | app token | Soft delete (30-day grace) | [§4.5](#45-delete-v1documentsdoc_id--soft-delete) |
| `POST /v1/documents/{doc_id}/restore` | app token | Undo a soft delete (while the tombstone row exists) | [§4.6](#46-post-v1documentsdoc_idrestore--undo-a-soft-delete) |
| `GET /v1/o/{doc_id}` | signed URL | Stream bytes (Range + ETag + CORS echo) | [§3.1](#31-get-v1odoc_id--stream-bytes) |
| `HEAD /v1/o/{doc_id}` | signed URL (`m=get`) | Headers only under a get signature | [§3.1](#31-get-v1odoc_id--stream-bytes) |
| `OPTIONS /v1/o/{doc_id}` | none (unsigned) | §2.6 CORS preflight — answered before the signature gate, never audited | [§3.2](#32-options-v1odoc_id--cors-preflight) |
| `PUT /v1/o/{doc_id}` | signed URL | Receive bytes | [§3.3](#33-put-v1odoc_id--receive-bytes) |
| `POST /v1/internal/admin/apps` | admin token + loopback | Register an app | [§5.3](#53-post-v1internaladminapps--register-an-app) |
| `GET /v1/internal/admin/apps` | admin token + loopback | List apps (policy + state, never secrets) | [§5.4](#54-get-v1internaladminapps--list-apps) |
| `POST /v1/internal/admin/apps/{app_id}/revoke` | admin token + loopback | Revoke an app | [§5.5](#55-post-v1internaladminappsapp_idrevoke--revoke-an-app) |
| `POST /v1/internal/admin/apps/{app_id}/rotate` | admin token + loopback | Rotate an app secret (new secret shown once) | [§5.8](#58-post-v1internaladminappsapp_idrotate--rotate-an-app-secret) |
| `PATCH /v1/internal/admin/apps/{app_id}` | admin token + loopback | Update an app's policy (quotas / origins / data class / grace) | [§5.9](#59-patch-v1internaladminappsapp_id--update-an-apps-policy) |
| `POST /v1/internal/admin/gc` | admin token + loopback | Trigger a GC sweep | [§5.6](#56-post-v1internaladmingc--trigger-a-gc-sweep) |
| `GET /metrics` | admin token + loopback | Prometheus text (§7.5) | [§5.7](#57-get-metrics) |

---

## 3. Byte endpoints (signed URLs)

Mounted at `/v1/o`. No bearer header — the query-string signature is the only
credential (§2.4). Order on the surface: per-IP rate limit → signature gate →
handler. Byte GET/PUT audit rows are **fail-closed**: the disclosure/removal
row must commit before the bytes move, and a failed audit write answers 503
rather than serving unaudited (§5.5).

### 3.1 `GET /v1/o/{doc_id}` — stream bytes

Requires a valid `m=get` signature. The lookup is app-scoped (the signature's
`a` must match the document's app) and live-only: missing, foreign, and
soft-deleted documents all answer the uniform 404. Object presence and size
sanity are checked before any bytes leave the node; a manifest row whose bytes
are missing or of the wrong size is corruption, answered 500 — not 404.

Response `200` headers — the §2.6 hygiene set rides on EVERY byte response:

| Header | Value |
|---|---|
| `content-type` | The recorded mime |
| `content-length` | Exact object size (or slice length on 206) |
| `accept-ranges` | `bytes` |
| `etag` | `"<sha256>"` — strong; the content digest IS the identity |
| `cache-control` | `private, no-store` |
| `content-disposition` | `inline` or `attachment` per the signed `d=`; sanitized basename (fallback `upload.bin`); non-ASCII names add the RFC 5987 `filename*=UTF-8''…` form with an ASCII fallback |
| `x-content-type-options` | `nosniff` |
| `referrer-policy` | `no-referrer` |
| `cross-origin-resource-policy` | `cross-origin` |
| `content-security-policy` | `default-src 'none'; sandbox` |
| `access-control-allow-origin` | The MATCHED entry of the signing app's allowlist, echoed verbatim — never `*`; absent without a matched `Origin` (§2.6) |
| `vary` | `Origin` (when the echo applies) |
| `access-control-expose-headers` | `content-disposition, content-length, etag, x-request-id` (with the echo) |

`Range` (§2.6): a single range answers `206` + `content-range`
(`bytes start-end/size`); `bytes=-N` serves the last N; an end past the
object clamps; unsatisfiable → `416` + `content-range: bytes */<size>`;
multi-range or malformed → the full `200` (RFC 9110 §14.2: an invalid Range
is ignored, not an error). `If-None-Match` matching the ETag (`*`, comma
lists, and `W/` prefixes compare by content) → `304` without a body.
`inline` is honored only for the sniffable allowlist — `text/html` and
`image/svg+xml` are not on it, so inline preview cannot become stored XSS.

The body streams from disk — never fully buffered (§2.4).

Errors: uniform 404 (all signature failures + not-found, §1.3), 429 (per-IP),
500 (`object missing` / `object corrupt`), 503 (audit write failed).

```sh
curl '<BASE_URL>/v1/o/<DOC_ID>?m=get&e=1700000000&a=app_x&u=<subject_tag>&d=attachment&mac=<MAC>' -o file.bin
```

### 3.2 `OPTIONS /v1/o/{doc_id}` — CORS preflight

Answered **before** signature verification (a preflight carries no signed
method), bounded by the per-IP bucket, and writes NO audit row (§6). The
allowlist comes from the URL's unsigned `a=` app id — a preflight authorizes
nothing; the actual request still faces the signature gate. Matched origin →
`204` with `access-control-allow-origin` (the matched entry, never `*`),
`access-control-allow-methods: GET, PUT, HEAD, OPTIONS`,
`access-control-allow-headers: content-type, content-disposition`,
`access-control-max-age: 600`, and NO `access-control-allow-credentials` (the
signed URL IS the credential). No match / no `Origin` / no `a=` → bare `204`,
no CORS headers (the browser does the blocking). Apps registered without an
allowlist are server-side (Mode A) only.

### 3.3 `PUT /v1/o/{doc_id}` — receive bytes

Requires a valid `m=put` signature minted for this doc_id. Enforcement order
(each step typed; §5.3 hardening, §2.3 cap):

| # | Check | Failure |
|---|---|---|
| 1 | Per-IP rate limit (before the signature gate) | 429 |
| 2 | Signature gate | uniform 404 |
| 3 | Per-subject upload bucket (§5.7) | 429 |
| 4 | Disk watermark (§7.3: a full disk is a clean 503 with its audit row) | 503 |
| 5 | Replay guard — any live **or soft-deleted** row with this doc_id (create-only: never an overwrite) | 409 — same-app replays carry `error.existing` (below) |
| 6 | Signed descriptor present (`z` + `t` — mint refuses PUT URLs without one) | uniform 404 |
| 7 | Content-Length pre-check vs the per-object cap (before the body is read) | 413 |
| 8 | `Content-Length` == the signed `z` (the descriptor cannot be widened) | 415 |
| 9 | Signed `t` on the allowlist | 415 |
| 10 | Per-chunk streaming cap (sha256 computed on the way; no full buffering) | 413 |
| 11 | Magic-byte sniff vs the signed `t` — mismatch rejects, **never overrides** | 415 |
| 12 | Body not empty | 400 |
| 13 | Delivered length == signed `z` | 415 |
| 14 | Declared digest: computed sha256 vs the signed `s=` parameter | 400 |
| 15 | Quota re-check + settle + manifest + `object_refs` + audit commit in one transaction (§2.3 A7) | 413 over quota, 409 on duplicate |

Every failed step releases the authorize-time quota lease (best-effort; the
GC reaps it anyway within the TTL).

The filename comes from the request's `Content-Disposition` `filename=`
parameter (quoted or bare; RFC 5987 `filename*` is not parsed), sanitized to a
basename; omission falls back to `upload.bin`.

The enforced media-type declaration is the SIGNED `t=` parameter (the authorize
request's `mime`, canonicalized) — the request's own `Content-Type` header is
not consulted (§2.6 amendment 1).

Response `201`:

| Field | Type | Meaning |
|---|---|---|
| `doc_id` | string | The ULID from the URL path |
| `sha256` | string | Computed digest (lowercase hex) |
| `size` | integer | Stored byte size |
| `mime` | string | Canonical recorded mime |

```sh
curl -X PUT '<BASE_URL>/v1/o/<DOC_ID>?m=put&e=1700000000&a=app_x&u=<subject_tag>&d=attachment&s=<sha256>&mac=<MAC>' \
  -H 'Content-Type: application/pdf' \
  -H 'Content-Disposition: attachment; filename="report.pdf"' \
  --data-binary @report.pdf
```

Response `409` (`document_exists`, step 5): the byte path is create-only, so
a retried PUT that lost its `201` reconciles from the EXISTING object instead
of overwriting it (OQ-3(i) of `docs/OFFLINE-SYNC.md`). When the existing row
belongs to the signing app, the envelope carries `error.existing` — the same
fields the `201` body returns, sourced from `documents` (the authoritative
manifest row, §3.2):

```json
{ "error": { "code": "document_exists", "message": "document already exists",
             "existing": { "doc_id": "…", "size": 4, "sha256": "…", "mime": "…" } } }
```

Client semantics: compare `existing.sha256` with the retry's own digest —
**match = already-synced** (treat the item as committed), **mismatch =
permanent conflict** (same key, different bytes are never overwritten). A row
belonging to a DIFFERENT app answers the bare envelope — no `existing`: the
payload never crosses apps (§2.3), and the create-only status distinction
(bare 409 vs 201) remains the spec's accepted minimum signal for a key a
client already knows (OFFLINE-SYNC.md §0 (c) sanctions exactly this shape;
the keyspace is 2^122, so it is not enumerable). The guard covers
soft-deleted rows too (doc_ids are taken forever).

---

## 4. App-token endpoints

All authenticate with `Authorization: Bearer <app secret>` and are scoped by
the authenticated `app_id` — a foreign app's document is indistinguishable
from a missing one (§2.3). The §5.7 per-IP gate runs **before** authentication
on every endpoint in this section.

### 4.1 `POST /v1/authorize` — mint a signed URL

Verify token → per-app rate limit → validate intent → mint → **reserve quota**
(PUT intents, §2.3 A7) → audit the mint (fail-closed: a failed mint-audit write
answers 503 rather than minting an unaudited URL, §5.5). A PUT intent above the
§7.3 disk watermark answers 503 before any lease or mint.

Request body:

| Field | Type | Required | Notes |
|---|---|---|---|
| `method` | `"get"` \| `"put"` | yes | |
| `doc_id` | string | `get`: required · `put`: optional | `get`: a live document of this app, else 404. `put` (OQ-3(i), issue #23): when present, a 26-char Crockford-base32 ULID (canonicalized to **uppercase**) or 36-char RFC 4122 UUID (canonicalized to **lowercase**); anything else is a 400 `bad_request` — never a 404, never silently replaced — and the descriptor is minted for the canonical key, so a retried upload re-derives the same document and reconciles through the §3.3 409 payload. When this app already holds the key (live or soft-deleted) the authorize succeeds **lease-free** — no quota reserve is taken (§2.3 A7 own-key exclusion). Absent: a fresh ULID, unchanged |
| `size` | integer | for `put` | Must be ≤ the app's per-object cap, else 413; also **reserved** against the app's aggregate quota (§2.3 A7 — 413 `quota exceeded` when the lease does not fit); SIGNED as `z=` |
| `mime` | string | for `put` | Must be on the §5.3 allowlist (aliases normalize); SIGNED as `t=` |
| `collection` | string | no | Opaque label (§2.3); non-empty, ≤ 128 bytes, no `\|`, no control chars |
| `sha256` | string | no | 64-hex (case-insensitive, normalized to lowercase); verified at signed-PUT completion |
| `subject` | string | yes | Trimmed, non-empty, ≤ 128 bytes, no control characters |
| `ttl` | integer | no | Seconds; clamped to 1..=`DOKUMENQ_SIGNED_URL_TTL_MAX` (default 120) |
| `single_use` | boolean | no | `true` is a 400 — disabled in v1 (§9 Q7) |
| `disposition` | string | no | `inline` or `attachment` (default) |

Response `200`:

| Field | Type | Meaning |
|---|---|---|
| `url` | string | The signed URL (§1.2), ready for the browser |
| `doc_id` | string | Existing id (`get`); the client-supplied key in its canonical case (ULID uppercase, UUID lowercase) or the freshly minted key (`put`) |
| `expires_at` | integer | Unix seconds |
| `node` | string | This node's id |

No node targeting yet (§2.4/§4.1): M1 always mints for the serving node.

```sh
curl -X POST '<BASE_URL>/v1/authorize' \
  -H 'Authorization: Bearer <APP_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"method":"put","size":1048576,"mime":"application/pdf","subject":"household:42","collection":"vault"}'
```

### 4.2 `PUT /v1/documents` — server-side upload

Quota (§2.3 A7): the multipart form declares no size, so the upload leases its
per-object cap before any byte streams and the commit settles the lease down to
the real size. An app whose quota cannot hold the cap is refused (413) before
uploading; above the §7.3 disk watermark the upload is a clean 503.

`multipart/form-data` for app-backend transfers (the §8 Mode-A adapter path).
Same hardening as the signed-PUT path — the two upload surfaces share one
implementation of the §5.3 rules and one per-subject budget.

Form contract:

| Part | Required | Notes |
|---|---|---|
| `subject` | yes | Same normalization as authorize; stored **raw** with `subject_kind='raw'` (§3.2), never in URLs or audit rows |
| `collection` | no | Same canonical-field policy as authorize |
| `sha256` | no | 64-hex; verified against the computed digest |
| `file` | yes | The **first** `file` part is the file; must declare a part content type (the sniff reference); optional filename is sanitized |

Rules: metadata fields must precede the `file` part (metadata after `file` is
never read); the last value of each repeated metadata field wins; unknown
fields are drained and ignored; at most 64 parts; each metadata field ≤ 4096
bytes and UTF-8.

Bounding (§5.3, §2.3): the whole request is capped at the per-object cap plus
1 MiB metadata slack at the parser layer — this bounds chunked/HTTP-2 requests
with no `Content-Length`, which the header pre-check cannot judge. The exact
file bound is the per-chunk streaming cap (strictly under the whole-request
ceiling, so an honest upload never hits the slack). The `Content-Length`
pre-check is conservative for multipart (it covers metadata + boundaries too).

Response `201` — the same body `GET /v1/documents/{doc_id}` serves:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Freshly minted ULID |
| `collection` | string \| null | |
| `filename` | string | Sanitized basename (fallback `upload.bin`) |
| `mime` | string | Canonical recorded mime |
| `size` | integer | Stored byte size |
| `sha256` | string | Computed digest (lowercase hex) |
| `home_node` | string | This node's id |
| `created_at` | integer | Unix seconds |

The raw `subject` deliberately stays out of every API response (§2.3).

### 4.3 `GET /v1/documents` — list

Query parameters:

| Param | Type | Default | Notes |
|---|---|---|---|
| `collection` | string | — | Trimmed before matching; canonical-field policy |
| `subject` | string | — | Normalized like both write paths; matches kind-exactly — the supplied subject against `subject_kind='raw'` rows and its server-derived tag against `'subject_tag'` rows. Apps never see or compute tags |
| `since` | integer | — | Unix seconds; `created_at >= since` |
| `limit` | integer | 50 | 1..=200 |
| `cursor` | string | — | Opaque `next_cursor` from the previous page (base64url keyset position; ≤ 512 chars) |

Lists this app's **live** documents only, ordered `created_at ASC, id ASC`
(oldest first). Response `200`:

| Field | Type | Meaning |
|---|---|---|
| `documents` | array | Document records (§4.2 shape) |
| `next_cursor` | string \| null | Pass back verbatim for the next page; `null` ends the list |

Errors: 400 for an invalid query (bad `limit`, negative `since`, malformed
cursor, unacceptable `collection`/`subject`), 401, 429.

```sh
curl '<BASE_URL>/v1/documents?collection=vault&limit=50' -H 'Authorization: Bearer <APP_TOKEN>'
```

### 4.4 `GET /v1/documents/{doc_id}` — metadata

Response `200`: the document record (§4.2 field table). Errors: 401, uniform
404 (unknown/foreign/soft-deleted), 400 (a path segment that is not valid
UTF-8 after percent-decoding), 429.

### 4.5 `DELETE /v1/documents/{doc_id}` — soft delete

The grace window is the app's §3.2/§9.1.9 override (`gc_grace_days`, `0`
allowed) falling back to the global `DOKUMENQ_GC_GRACE_DAYS` — the vault's
hard-delete promise configures as `gc_grace_days: 0` at registration.

Sets `deleted_at`; the audit row commits **in the same transaction** (§6 — a
failed audit write rolls the delete back). Consequences:

- every later GET/list treats the document as nonexistent (uniform 404, §1.3);
- the doc_id stays taken — a replayed signed-PUT URL answers a typed 409
  forever (R2-A1);
- bytes survive the grace window (`DOKUMENQ_GC_GRACE_DAYS`, default 30 days,
  §9 Q6) and are reclaimed only by a GC sweep (§5.3);
- the undo is the restore endpoint ([§4.6](#46-post-v1documentsdoc_idrestore--undo-a-soft-delete)) —
  available until a GC sweep collects the tombstone row.

Response `200`: `{"id": <doc_id>, "deleted_at": <unix seconds>}`. Errors: 401,
uniform 404 (unknown/foreign/already-deleted), 429.

```sh
curl -X DELETE '<BASE_URL>/v1/documents/<DOC_ID>' -H 'Authorization: Bearer <APP_TOKEN>'
```

### 4.6 `POST /v1/documents/{doc_id}/restore` — undo a soft delete

Clears `deleted_at` on the requesting app's own tombstoned row (§6 restore:
"only while the grace window is open" — the tombstone row's existence IS the
open window: a GC sweep removes the row exactly when the window closes, so
there is no separate window check to get wrong). The §5.5 audit row commits
in the SAME transaction as the un-delete (the DELETE rule — a failed audit
write rolls the restore back), and the restore is an UPDATE on the app's own
row, which the §5.5 append-only triggers do not fence (they fence only
`audit_log`).

Semantics:

- the doc_id, collection, filename, mime, size, sha256, subject and
  `created_at` are untouched — restore re-serves the SAME document (the
  strong ETag `"<sha256>"` is unchanged, so cached byte responses stay
  coherent);
- a RE-delete after a restore anchors a FRESH grace window on the new
  `deleted_at` — a restored document is never immediately GC-eligible;
- GC-race semantics (pinned and tested): a restore racing a sweep that has
  listed but NOT yet collected the tombstone WINS (the sweep's per-document
  collect predicate re-checks `deleted_at IS NOT NULL` in its own
  transaction and becomes a no-op; the purge phase re-derives its protected
  set from a fresh manifest anti-join the restored row now guards); a
  restore arriving after the candidate was COLLECTED answers the uniform
  404 — nothing resurrects a collected document;
- unknown, foreign-app, LIVE (nothing to restore — including the second of
  two racing restores), and GC-collected documents all answer the uniform
  404 (§1.3 — byte-identical, no existence leak);
- the §5.7 per-IP documents bucket gates the route (§6 rate-limit table,
  "Per-IP · documents");
- a restore can bring live usage back above the app's aggregate quota (the
  soft delete freed the headroom while the tombstone stood; §2.3 pins quota
  enforcement at authorize and PUT completion only — restore is not a new
  write, so it is not a third enforcement point; uploads stop with 413
  until the app is under again).

Response `200`:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The restored doc_id |
| `restored_at` | integer | Unix seconds of the restore |

Errors: 401, uniform 404 (unknown/foreign/live/collected), 429.

```sh
curl -X POST '<BASE_URL>/v1/documents/<DOC_ID>/restore' -H 'Authorization: Bearer <APP_TOKEN>'
```

---

## 5. Admin & ops

### 5.1 `GET /v1/healthz`

Unauthenticated (§6); the listener is loopback-bound and nginx restricts what
it forwards (§5.8). Never rate-limited — monitoring must not 429.

| Field | Type | Meaning |
|---|---|---|
| `status` | string | `"ok"` or `"degraded"` |
| `node` | string | Node id |
| `checks.manifest` | boolean | Manifest DB reachable/writable |
| `checks.data_root` | boolean | `data/` and `manifest/` dirs present |

Status `200` when all checks pass, `503` otherwise.

### 5.2 `GET /v1/readyz`

Readiness (§6): the manifest accepts a write transaction, the data root is
reachable, and the §7.3 disk watermark is not exceeded — `503` when any check
fails. Unlike [`healthz`](#51-get-v1healthz), which never checks disk (a full
disk must not restart-loop the service), readiness is exactly where the
watermark belongs.

```json
{ "status": "ok", "node": "n1",
  "checks": { "manifest": true, "data_root": true, "disk": true },
  "disk": { "used_pct": 41, "free_bytes": 68719476736, "watermark_pct": 90 } }
```

### 5.3 `POST /v1/internal/admin/apps` — register an app

Gates, in order: loopback peer (non-loopback → bare empty 404, token never
compared), then the admin bearer token (failure → 401 + `admin.reject` audit
row). Issues `app_id` + a 256-bit base64url secret **once** — the response
body is the only plaintext that ever exists; the manifest keeps the SHA-256
hash (§2.3).

Request body (all fields optional — `{}` is the all-defaults server-side app):

| Field | Type | Meaning |
|---|---|---|
| `allowed_origins` | string[] | §2.6 CORS allowlist (http(s) origins, normalized, deduped). Empty/omitted = server-side only |
| `data_class` | string | `general` (default) or `identity` — identity requires the vps-written LUKS attestation (§5.4), else 503 |
| `quota_bytes` | integer | Aggregate live-bytes quota (§2.3, logical bytes) — `> 0` |
| `quota_objects` | integer | Aggregate live-object-count quota — `> 0` |
| `max_upload_bytes` | integer | Per-object cap override, clamped to `DOKUMENQ_MAX_UPLOAD_BYTES_CEILING` |
| `gc_grace_days` | integer | §3.2/§9.1.9 per-app soft-delete → hard-delete window override. `0` = hard delete (the vault contract); omitted = the global `DOKUMENQ_GC_GRACE_DAYS`. Negative is a 400 |

Response `201`:

| Field | Type | Meaning |
|---|---|---|
| `app_id` | string | `app_<lowercase ULID>` |
| `secret` | string | The app's bearer secret — shown once |
| `allowed_origins` / `data_class` / `quota_bytes` / `quota_objects` / `max_upload_bytes` | — | The stored policy |

```sh
curl -X POST 'http://127.0.0.1:8081/v1/internal/admin/apps' -H 'Authorization: Bearer <ADMIN_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"allowed_origins":["https://rumaq.ahaqqu.com"],"data_class":"identity","quota_bytes":1073741824,"max_upload_bytes":12582912}'
```

### 5.4 `GET /v1/internal/admin/apps` — list apps

Policy and state of every registered app — never secret material. Rows carry
`app_id`, `allowed_origins`, `data_class`, `quota_bytes`, `quota_objects`,
`max_upload_bytes`, `created_at`, `revoked_at`.

```sh
curl 'http://127.0.0.1:8081/v1/internal/admin/apps' -H 'Authorization: Bearer <ADMIN_TOKEN>'
```

### 5.5 `POST /v1/internal/admin/apps/{app_id}/revoke` — revoke an app

Sets `revoked_at`: the app token stops authenticating immediately and
outstanding signed URLs die within one TTL (§2.3). Audited; an unknown app is a
typed 404.

```sh
curl -X POST 'http://127.0.0.1:8081/v1/internal/admin/apps/<APP_ID>/revoke' -H 'Authorization: Bearer <ADMIN_TOKEN>'
```

### 5.6 `POST /v1/internal/admin/gc` — trigger a GC sweep

Same gate shape as registration. Takes **no request parameters**: per-run
bounds are fixed constants — at most 500 documents collected, 50 000 objects
examined, 2 000 objects purged, 256 MiB freed per run, with a 1-hour mtime
stability guard that defers objects an in-flight publish may be writing. A
backlog unwinds across repeated runs; the summary reports what remains
(§3.2 refcounted GC, §9 Q6).

What a sweep does: releases expired quota leases (§2.3) and sweeps abandoned
`.part` uploads (§3.3), then hard-deletes soft-deleted documents past their
app's effective grace window
anchored on `deleted_at` (rows, `object_refs`, and grants leave in one
transaction per document, audited), then unlinks objects referenced by
neither `object_refs` nor `documents` — live documents are never touched, and
bytes shared by dedupe siblings survive until the last ref drops.

Response `200`:

| Field | Type | Meaning |
|---|---|---|
| `documents_collected` | integer | Hard-deleted this run |
| `objects_purged` | integer | Objects unlinked this run |
| `bytes_freed` | integer | Bytes reclaimed |
| `reservations_reaped` | integer | Expired §2.3 quota leases released (A7 GC) |
| `temp_parts_removed` | integer | Abandoned `.part` uploads swept from `data/tmp` (§3.3) |
| `documents_remaining` | boolean | Soft-deleted docs past grace still queued — re-trigger |
| `objects_truncated` | boolean | Listing/purge bounds truncated this run — re-trigger |
| `skipped_fresh` | integer | Orphans deferred by the mtime stability guard (collect on a later run, never lost) |

Not rate-limited (§5.7 enumerates app-facing surfaces only). Wrong method:
non-loopback answers the bare empty 404, loopback answers `405` +
`Allow: POST` as the operator's debugging hint (the internal-route
method-gate shape, §1.3 — shared with registration).

```sh
curl -X POST 'http://127.0.0.1:8081/v1/internal/admin/gc' -H 'Authorization: Bearer <ADMIN_TOKEN>'
```

### 5.7 `GET /metrics`

The §7.5 Prometheus text exposition on the admin listener (§2.5.2) — admin
token required; scraped over SSH/tailnet or a loopback-only scrape, never
through the public vhost. Counters: `dokumenq_requests_total{surface}`,
`dokumenq_request_latency_seconds_sum{surface}`,
`dokumenq_response_status_total{class}` (incl. `429`), `dokumenq_bytes_total`
(byte path in/out), `dokumenq_uploads_total{outcome,reason}`,
`dokumenq_object_missing_total`. Gauges (scrape-time): `dokumenq_disk_bytes`,
`dokumenq_disk_used_percent{watermark}`, `dokumenq_manifest_bytes`,
`dokumenq_audit_rows`, `dokumenq_quota_reservations`,
`dokumenq_snapshot_age_seconds` (absent until the first §5.6 snapshot exists).

### 5.8 `POST /v1/internal/admin/apps/{app_id}/rotate` — rotate an app secret

Same gate shape as registration (loopback peer first — non-loopback answers
the bare empty route-miss 404, token never compared — then the admin bearer
token). Mints a fresh 256-bit base64url secret, REPLACES the stored hash,
and returns the plaintext exactly once (registration semantics, §2.3).

**Old-secret invalidation is IMMEDIATE** — there is no overlap window.
DESIGN.md §2.3 sanctions exactly this ("rotation = issue new credential,
revoke old"); the §5.12/§6 sketch of a `secret_prev_hash` grace window is
NOT implemented (the shipped schema has no such column — see [Design
deltas](#9-design-deltas)). Outstanding signed URLs are unaffected by the
rotation (they are signed against the node's signing key, not the app
secret) and still die on their own TTL / at revocation.

Revocation composes honestly: a revoked app's secret can be rotated (the row
is the credential of record), but the app stays revoked — the new secret
does not resurrect authentication.

Response `200` — the policy view (the list row shape, §5.4) plus the
one-time secret:

| Field | Type | Meaning |
|---|---|---|
| `app_id` | string | |
| `secret` | string | The NEW bearer secret — shown once, never again |
| `rotated_at` | integer | Unix seconds of the rotation |
| `allowed_origins` / `data_class` / `quota_bytes` / `quota_objects` / `max_upload_bytes` / `gc_grace_days` / `created_at` / `revoked_at` | — | The stored policy (never secret material) |

Errors: typed 404 (`not_found`, message `app not found`) for an unknown app
— the same byte-identical body revoke answers — 401.

```sh
curl -X POST 'http://127.0.0.1:8081/v1/internal/admin/apps/<APP_ID>/rotate' \
  -H 'Authorization: Bearer <ADMIN_TOKEN>'
```

### 5.9 `PATCH /v1/internal/admin/apps/{app_id}` — update an app's policy

The policy surface behind the premium lever (§6 PATCH, #384/#377): updates a
registered app's quotas, per-object cap override, grace window, §2.6 CORS
allowlist, and §5.4 data class on the admin listener. Validation runs the
SAME code paths registration runs — every field a PATCH validates must
accept or reject exactly as registration would (no drift; the test suite
pins the parity field-for-field). Audited (`admin.app.updated`); an unknown
app answers revoke's typed 404.

The body is TRI-STATE — omitted, `null`, and a value mean three things:

| Body shape | Meaning |
|---|---|
| field omitted | Leave the stored policy untouched |
| field `null` | Clear: unlimited quota / the global grace window / an empty allowlist (server-side only) / `general` |
| field with a value | Validate against the registration rules and set |

Request fields (same vocabulary as [registration](#53-post-v1internaladminapps--register-an-app)):
`allowed_origins`, `data_class`, `quota_bytes`, `quota_objects`,
`max_upload_bytes` (clamped to the §7.3 ceiling), `gc_grace_days` (`0`
allowed per app — the vault's hard-delete contract; negative is a 400). An
empty body (`{}`) is a legal no-op that reads the policy back.

The §5.4 at-rest gate applies to PATCH exactly as to registration:
`data_class: "identity"` without the host attestation is a fail-closed 503
BEFORE the row changes, with its audited reject row.

Response `200` — the §6 policy view, the list row shape, never secret
material: `app_id`, `allowed_origins`, `data_class`, `quota_bytes`,
`quota_objects`, `max_upload_bytes`, `gc_grace_days`, `created_at`,
`revoked_at`. Errors: typed 404 (unknown app), 400 (validation, message
identical to registration's), 503 (identity without attestation), 401.

Wrong method: non-loopback answers the bare empty 404, loopback answers
`405` + `Allow: PATCH` (the internal-route method-gate shape, §1.3).

```sh
curl -X PATCH 'http://127.0.0.1:8081/v1/internal/admin/apps/<APP_ID>' \
  -H 'Authorization: Bearer <ADMIN_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"quota_bytes": 1073741824, "gc_grace_days": 0}'
```

---

## 6. Rate limits (§5.7)

Token buckets; burst capacity equals the per-minute rate (one minute's worth)
and refill is that rate spread continuously over the minute. Each surface
carries its own bucket set — exhausting one never starves another.

| Bucket | Applies to | Key | Default/min |
|---|---|---|---|
| Per-IP · authorize | `POST /v1/authorize` | peer IP (checked **before** auth) | 100 |
| Per-app · authorize | `POST /v1/authorize` | `app_id` (after auth) | 60 |
| Per-IP · documents | `/v1/documents*` | peer IP (before auth) | 100 |
| Per-IP · bytes | `/v1/o/*` (incl. non-routed shapes) | peer IP (before signature) | 100 |
| Per-subject · uploads | signed PUT **and** `PUT /v1/documents` — one budget across both paths | (`app_id`, `subject_tag`) | 20 |

Not limited: `/v1/healthz` and `/v1/internal/*` (admin-token + loopback gated).

A tripped bucket answers **429** with a `Retry-After` header (seconds, ≥ 1)
and the body `{"error":"rate limit exceeded"}`, and writes **no audit row**
— bounding the audit log is the limiter's job. Tracked buckets are LRU-capped
(`DOKUMENQ_RATE_LIMIT_BUCKETS_MAX`, default 16384) so key floods cannot balloon
the heap; an evicted bucket restarts full.

---

## 7. Error envelope

Every typed error follows the DESIGN §6 envelope — `code` is the stable
contract, `message` is human-only:

```json
{ "error": { "code": "document_exists", "message": "document already exists" } }
```

| Status | `error.code` | When |
|---|---|---|
| 400 | `bad_request` | Malformed body/query/path (message names the field, e.g. `invalid cursor`) |
| 401 | `unauthorized` | Missing/invalid app or admin token |
| 404 | `not_found` | Uniform not-found (§1.3): byte-identical body for every gated rejection and every route miss under `/v1/documents` and `/v1/o` |
| 404 | — | Bare route-miss / non-loopback internal probe: empty body, no `Allow` header (never references document state) |
| 405 | — | Wrong method: `Allow` header on loopback internal-admin probes; axum defaults elsewhere; the byte/documents families answer the headerless uniform 404 instead (§1.3) |
| 409 | `document_exists` | Signed-PUT replay / duplicate doc_id — same-app replays add `error.existing` `{doc_id, size, sha256, mime}` (§3.3); foreign-app replays answer the bare envelope (§2.3) |
| 413 | `payload_too_large` | Over-cap upload (`size exceeds the upload cap`) or aggregate quota (§2.3 A7, `quota exceeded`) |
| 415 | `unsupported_media_type` | Unlisted declaration, sniff mismatch, or signed-`z` length mismatch |
| 429 | `rate_limited` | Rate limit exceeded — always with `Retry-After` |
| 500 | `internal_error` | Internal fault (details only in the log, §2.2) |
| 503 | `service_unavailable` | Fail-closed audit write, unreadable manifest, missing credential row, absent §5.4 attestation for an identity app, **disk above the §7.3 watermark** |

Corrupt-state signals on the byte path (`object missing`, `object corrupt`)
answer 500, not 404 — a manifest row whose bytes vanished is corruption, and
the uniform 404 is reserved for legitimate no-existence answers.

---

## 8. Configuration surface (§7.3 — names only, values never in any repo)

Required (startup fails fast, listing every missing variable):

| Variable | Meaning |
|---|---|
| `DOKUMENQ_NODE_ID` | This node's registry id (≤ 128 bytes) |
| `DOKUMENQ_SIGNING_SECRET_FILE` | Path to the per-node HMAC signing key (0600 root-owned; ≥ 32 bytes) |
| `DOKUMENQ_ADMIN_TOKEN_FILE` | Path to the admin token (0600 root-owned) |
| `DOKUMENQ_BASE_URL` | Public base URL inside signed URLs; http(s), no credentials, no query/fragment, trailing slash normalized |

Optional:

| Variable | Default | Validation |
|---|---|---|
| `DOKUMENQ_DATA_ROOT` | `/srv/dokumenq` | — |
| `DOKUMENQ_REGISTRY_PATH` | `<data_root>/config/registry.json` | — |
| `DOKUMENQ_LISTEN_ADDR` | `127.0.0.1:8080` | Must parse as a socket address |
| `DOKUMENQ_ADMIN_LISTEN_ADDR` | `127.0.0.1:8081` | Loopback only — the admin listener is never proxied (§2.5.2) |
| `DOKUMENQ_ROLE` | `control+data` | M1 value; `control`/`data` are rejected as M3 roles |
| `DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT` | 10485760 (10 MiB, amendment 1 #6) | Must be > 0 and ≤ the ceiling |
| `DOKUMENQ_MAX_UPLOAD_BYTES_CEILING` | 104857600 (100 MiB) | Must be > 0; bounds every per-app override |
| `DOKUMENQ_DISK_WATERMARK_PCT` | 90 | 1..=99 — uploads 503 and readiness flips above it (§7.5) |
| `DOKUMENQ_AT_REST_ATTESTATION_FILE` | unset | When set, its presence gates `data_class=identity` registration (§5.4) |
| `DOKUMENQ_SIGNING_KEY_PREVIOUS_FILE` | unset | Previous-epoch key, accepted for one TTL window during rotation (§5.12) |
| `DOKUMENQ_SUBJECT_TAG_KEY_FILE` | unset | Purpose-separated subject-tag key; without it tags derive from the signing key (startup warning) |
| `DOKUMENQ_SIGNED_URL_TTL_MAX` | 300 | Must be 1..=300 (§5.2) |
| `DOKUMENQ_GC_GRACE_DAYS` | 30 | Must be **> 0** — a 0-day window would silently disable the §9 Q6 undo window and is a startup error |
| `DOKUMENQ_LOG_LEVEL` | `info` | Must be a valid `tracing` filter (`trace`…`off`, or `target=level` directives) — an invalid value fails startup, never a silent fallback |
| `DOKUMENQ_RATE_LIMIT_AUTHORIZE_APP_PER_MIN` | 60 | 1..=1 000 000 |
| `DOKUMENQ_RATE_LIMIT_IP_PER_MIN` | 100 | 1..=1 000 000 |
| `DOKUMENQ_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN` | 20 | 1..=1 000 000 |
| `DOKUMENQ_RATE_LIMIT_BUCKETS_MAX` | 16384 | 1..=1 000 000 |

---

## 9. Design deltas

Where the shipped code differs from `docs/DESIGN.md`, the code wins. Known
deltas:

1. **Signed-URL parameters** (§2.4): shipped URLs carry the amendment-1
   descriptor inside the MAC — `d` (disposition, always present), `c`
   (collection), `s` (declared sha256), `z` (size) and `t` (mime) on PUT
   intents, plus the §5.12 `k` key-epoch id; `jti` is reserved but never
   minted in v1. The §2.4 sketch's field order is implemented as specified.
2. **App-token upload lease** (§2.3 A7): the multipart form declares no size,
   so `PUT /v1/documents` reserves the app's per-object CAP (the honest upper
   bound) and the commit settles the lease down to the real size. The
   signed-PUT path leases the exact signed `z`.
3. **§5.4 runtime gate**: the at-rest attestation is re-checked on the BYTE
   path (GET/HEAD/PUT `/v1/o/*`) — documents CRUD metadata still serves
   without it, and a credential-less `app_id` inherits the global posture
   rather than 503ing (the §2.3 uniform-404 discipline outranks the gate;
   upload paths keep their fail-closed credential pre-checks).
4. **Commit-time credential lookup** (§2.3): a vanished credential row at PUT
   completion is treated as "no quota is knowable" in the store layer; the
   fail-closed 503 for missing rows lives at the upload pre-checks
   (`resolve_upload_cap`) on both surfaces. The service never deletes
   credential rows, so the case is corrupt-state only.
5. **Rate-limit surface** (§5.7): documents CRUD also carries a pre-auth
   per-IP bucket, and the per-subject upload bucket also applies to the
   app-token multipart upload (one budget across both upload paths) — the
   design named only authorize + byte endpoints and the signed PUT.
6. **GC trigger** (§6): the sweep takes no per-call parameters; per-run bounds
   are fixed constants with the summary reporting truncation for re-trigger.
7. **Media-type allowlist** (§5.3 "declared mime"): only `image/jpeg`
   (`image/jpg` normalizes), `image/png`, `image/gif`, `image/webp`,
   `application/pdf`, `application/zip`, `text/plain`, and
   `application/octet-stream` (passthrough, no sniff) are accepted; other
   declarations are a 415 before the body is read.
8. **No node targeting** (§2.4/§4.1): M1 is single-node; `POST /v1/authorize`
   always mints for the serving node (no owner-redirect hop).
9. **Secret rotation is immediate** (§5.8): the DESIGN.md §5.12/§6 sketch
   moves the old hash to a `secret_prev_hash` column for an overlap window
   (24 h default); the shipped schema has no such column, so rotation
   replaces the hash atomically and the old secret stops authenticating
   instantly — the semantics §2.3 itself pins ("rotation = issue new
   credential, revoke old"), mirroring revoke. An overlap window, if ever
   wanted, is migration 0010 plus this page.
10. **PATCH surface fields** (§5.9 vs §6 "Quotas / origins / CIDRs / data
    class"): the `authorize_cidrs` server-side caller allowlist (A2) has no
    schema column, so the shipped PATCH covers quotas / per-object cap /
    grace window / origins / data class only; CIDRs stay on the §10 list.

---

## 10. Not yet shipped (M2+)

- **Off-box archival target** — the §5.6 nightly restic/R2 hand-off ships as
  an interface stub (`dokumenq::archive`, no credentials); snapshots stay
  local under `{data_root}/snapshots/` until the ops slice provisions the
  target. The hourly snapshot mechanism itself is live.
- **`authorize_cidrs` policy field** (§6 PATCH/A2) — the server-side caller
  allowlist has no schema column; [§5.9](#59-patch-v1internaladminappsapp_id--update-an-apps-policy)
  ships without it.
- **Read grants** — removed from v1 by amendment 1 (§3.2); the table remains
  as schema residue for now.
- **Cluster view** — `GET /v1/internal/cluster` registry/ring introspection
  (§6; M3).
- **Single-use signed URLs** — the `jti` nonce table (§2.4/§9 Q7) is built-in
  but off; `single_use=true` is a 400.
- **`prefix` list filter** (§6) — deferred until a consumer needs it.
- **Node targeting + per-node hostnames** (§2.4/§4.1) — M3 multi-node; M1
  always mints for the serving node.

---

## 11. Offline sync engine (`clients/offline`) — contract cross-reference

The offline sync engine ([`clients/offline/`](../clients/offline/README.md),
spec [OFFLINE-SYNC.md](OFFLINE-SYNC.md)) is this repo's reference browser
consumer of the byte path. It is a **host-agnostic transport**: the host app
implements the `Authorizer` (the engine never calls
[`POST /v1/authorize`](#41-post-v1authorize--mint-a-signed-url) itself and
never holds the app token), and the engine performs exactly three kinds of
server contact:

| Engine contact | Endpoint | Consumed how |
| --- | --- | --- |
| Mint (via the HOST's backend only) | [`POST /v1/authorize`](#41-post-v1authorize--mint-a-signed-url) | The host backend authenticates its user, checks `ownerKey` against the subject (fail closed), then calls authorize with the app token and forwards `{url, doc_id}` to the browser. `put` intents carry the optional client `doc_id` — the engine's queue id, a lowercase UUID v4 (the server's canonical UUID form; ULIDs normalize to uppercase). A re-authorize for a key this app already holds is **lease-free** (§2.3 A7 own-key exclusion), which is what makes the reconcile re-authorize cheap. |
| Bytes | [`PUT /v1/o/{doc_id}`](#33-put-v1odoc_id--receive-bytes) | One fresh signed URL per attempt (TTL ≤ 300 s — it is never persisted or reused); headers are exactly `content-type` + `content-disposition`, fetch options pinned (`credentials: 'omit'`, `mode: 'cors'`, `redirect: 'error'`, `referrerPolicy: 'no-referrer'`); the URL must be same-origin with the configured base URL or the engine refuses to send. |
| Reachability probe | [`GET /v1/healthz`](#51-get-v1healthz) | One no-CORS, credential-free request as a **reachability hint only** (its opaque response cannot distinguish 200 from 503); the upload attempt itself is always the authoritative verdict. |

Never consumed by the engine: `GET`/`HEAD /v1/o` (a `get` signature is
host-side), the [`/v1/documents`](#4-app-token-endpoints) CRUD family
(app-token surface — the host's metadata record is its own), and the admin
surface.

**Signed-PUT status → engine classification** (OFFLINE-SYNC.md §5.3; the
[§3.3 enforcement order](#33-put-v1odoc_id--receive-bytes) and the
[§6 envelope](#7-error-envelope) are the server side):

| Server response | Engine classification | Engine behavior |
| --- | --- | --- |
| `201` + body `sha256` == the item digest | success | → `uploaded`; body `doc_id` must equal the URL's target or the response is refused |
| `201` + `sha256` differs | permanent | corruption/engine bug — never re-uploaded |
| `409` **same-app** with `error.existing {doc_id, size, sha256, mime}` | reconcile | digest **equal** → already-synced: advance as if the `201` had arrived (the OQ-3(i) exactly-once reconcile for a lost response); digest **different** → permanent conflict — same key, different bytes are never overwritten |
| `409` **bare** (no `existing`) | permanent conflict | cross-app replay (the payload never crosses apps, §2.3) — the key is taken forever; discard and re-capture with a new id. (A **same-app** retry can also answer bare: when the server's `DuplicateDocument` conflict-payload lookup faults, the already-fixed 409 outcome degrades to the bare envelope rather than a 5xx masking the conflict. The conservative classification is safe there — the bytes are never re-uploaded and no duplicate is created — but an already-committed item stays `failed{permanent: conflict}` instead of self-healing through the digest reconcile above.) |
| `404` ([uniform](#13-the-fail-closed-404-discipline)) | **ambiguous** | it is also the expired/tampered-signature answer — one fresh authorize + one immediate retry, then retryable(network); never permanent, never read as "the doc is gone" |
| `400` | permanent | step 14 digest mismatch / empty body — retrying cannot change the answer |
| `413` | blocked(quota) | phase discriminator: the per-object cap was checked locally at enqueue, so an upload-phase 413 is [aggregate quota](#41-post-v1authorize--mint-a-signed-url) (§2.3 A7) — recoverable, never permanent |
| `415` | permanent | signed `z`/`t` mismatch, unlisted mime, sniff mismatch — the descriptor cannot be satisfied by retrying |
| `429` + `Retry-After` | retryable(rate-limited) | `Retry-After` (seconds, ≥ 1) is honoured verbatim and wins over the backoff curve ([§6](#6-rate-limits-57)) |
| `5xx` / `503` | retryable | disk watermark, fail-closed audit write — transient |
| `fetch` throws / opaque response | retryable(network) | a thrown fetch is **not** proof of offline (includes the missing-`allowed_origins` preflight failure — register the browser origin, §5.3) |

**Reconcile summary.** The engine persists the authorize response's `doc_id`
verbatim (`serverDocId`, never assumed equal to the queue id) and re-derives
the same document on every retry because the client-chosen `doc_id` is
stable. A `409` with a digest match is the "already-synced" signal; a digest
mismatch or a bare cross-app 409 is permanent; a second consecutive 404 is
retryable. The `2^122` keyspace makes cross-app collisions non-enumerable
(OFFLINE-SYNC.md §0(c) sanctions the bare-409 shape). A drain serializes one
item at a time precisely because the [per-app authorize bucket](#6-rate-limits-57)
is 60/min and the per-subject upload bucket is 20/min.
