# DokumenQ — HTTP API Reference

| | |
|---|---|
| Status | M1 shipped surface — describes implemented behavior, not design aspirations |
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
  (`POST /v1/internal/admin/apps`); the manifest stores only the SHA-256 hash
  and lookups go by hash, so a revoked credential never authenticates (§2.3).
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
unauthenticated endpoint is `GET /v1/healthz`, which exposes readiness bits —
no document data.

### 1.2 Signed-URL format

```
https://<BASE_URL>/v1/o/<doc_id>?m=get|put&e=<unix>&a=<app_id>&u=<subject_tag>&d=inline|attachment[&c=<collection>][&s=<sha256>][&jti=<nonce>]&mac=<b64url>
```

| Param | Meaning | Signed? |
|---|---|---|
| `m` | Method scope: `get` or `put` | yes |
| `e` | Expiry, unix seconds | yes |
| `a` | Issuing `app_id` | yes |
| `u` | `subject_tag` (16 lowercase hex) | yes |
| `d` | Disposition honored by signed GETs: `inline` or `attachment` (default `attachment`) | yes |
| `c` | Optional collection label, recorded on manifest creation (signed PUT) | yes |
| `s` | Optional declared sha256 (64-hex), verified at signed-PUT completion | yes |
| `jti` | Reserved for single-use URLs — minted as `None` in v1 (§9 Q7) | yes |
| `mac` | HMAC-SHA256 over the canonical string, base64url | — |

`mac = HMAC-SHA256(node_signing_secret, node|doc_id|method|expiry|app_id|subject_tag[|jti][|collection][|sha256]|disposition)`.
Every path segment and query value is percent-encoded (RFC 3986 unreserved
set) at mint and percent-decoded at parse, so special characters cannot split
the URL; the canonical string itself is `|`-joined, and every field in it must
be non-empty, ≤ 128 bytes, `|`-free, and control-char-free (§5.2).

### 1.3 The fail-closed 404 discipline

Every no-existence-leak rejection on this API produces **one identical
response** — status `404`, body `{"error":"document not found"}`:

- byte-path gate rejections: malformed, tampered, expired, wrong-method
  signatures; unknown, **foreign-app**, and **soft-deleted** documents (§2.3,
  §5.2);
- documents CRUD lookups: unknown, foreign, and already-deleted documents
  alike — never a distinct "was deleted" body (§6);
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
| `GET /v1/healthz` | none | Liveness/readiness | [§5](#5-admin--ops) |
| `POST /v1/authorize` | app token | Mint a short-TTL signed URL | [§4.1](#41-post-v1authorize--mint-a-signed-url) |
| `PUT /v1/documents` | app token | Server-side multipart upload (adapter path) | [§4.2](#42-put-v1documents--server-side-upload) |
| `GET /v1/documents` | app token | List (cursor pagination) | [§4.3](#43-get-v1documents--list) |
| `GET /v1/documents/{doc_id}` | app token | Document metadata | [§4.4](#44-get-v1documentsdoc_id--metadata) |
| `DELETE /v1/documents/{doc_id}` | app token | Soft delete (30-day grace) | [§4.5](#45-delete-v1documentsdoc_id--soft-delete) |
| `GET /v1/o/{doc_id}` | signed URL | Stream bytes | [§3.2](#32-get-v1odoc_id--stream-bytes) |
| `PUT /v1/o/{doc_id}` | signed URL | Receive bytes | [§3.3](#33-put-v1odoc_id--receive-bytes) |
| `POST /v1/internal/admin/apps` | admin token + loopback | Register an app | [§5.2](#52-post-v1internaladminapps--register-an-app) |
| `POST /v1/internal/admin/gc` | admin token + loopback | Trigger a GC sweep | [§5.3](#53-post-v1internaladmingc--trigger-a-gc-sweep) |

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

Response `200`:

| Header | Value |
|---|---|
| `content-type` | The recorded mime |
| `content-length` | Exact object size |
| `cache-control` | `private, no-store` |
| `content-disposition` | `inline` or `attachment` per the signed `d=`; always with a sanitized basename (fallback `upload.bin`) |
| `x-content-type-options` | `nosniff` |

The body streams from disk — never fully buffered (§2.4). **No Range support**:
a `Range` header is ignored and the full body is served (`200`).

Errors: uniform 404 (all signature failures + not-found, §1.3), 429 (per-IP),
500 (`object missing` / `object corrupt`), 503 (audit write failed).

```sh
curl '<BASE_URL>/v1/o/<DOC_ID>?m=get&e=1700000000&a=app_x&u=<subject_tag>&d=attachment&mac=<MAC>' -o file.bin
```

### 3.2 `PUT /v1/o/{doc_id}` — receive bytes

Requires a valid `m=put` signature minted for this doc_id. Enforcement order
(each step typed; §5.3 hardening, §2.3 cap):

| # | Check | Failure |
|---|---|---|
| 1 | Per-IP rate limit (before the signature gate) | 429 |
| 2 | Signature gate | uniform 404 |
| 3 | Per-subject upload bucket (§5.7) | 429 |
| 4 | Replay guard — any live **or soft-deleted** row with this doc_id | 409 |
| 5 | Content-Length pre-check vs the per-object cap (before the body is read) | 413 |
| 6 | `Content-Type` declaration present | 400 |
| 7 | `Content-Type` on the allowlist ([§4.2](#42-put-v1documents--server-side-upload)) | 415 |
| 8 | Per-chunk streaming cap (sha256 computed on the way; no full buffering) | 413 |
| 9 | Magic-byte sniff vs declared mime — mismatch rejects, **never overrides** | 415 |
| 10 | Body not empty | 400 |
| 11 | Declared digest: computed sha256 vs the signed `s=` parameter | 400 |
| 12 | Manifest + `object_refs` + audit commit in one transaction | 409 on duplicate |

The filename comes from the request's `Content-Disposition` `filename=`
parameter (quoted or bare; RFC 5987 `filename*` is not parsed), sanitized to a
basename; omission falls back to `upload.bin`.

The enforced media-type declaration is the PUT request's own `Content-Type`
header — the `mime` supplied at authorize time is validated but **not** carried
into the signature (see [Design deltas](#9-design-deltas)).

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

---

## 4. App-token endpoints

All authenticate with `Authorization: Bearer <app secret>` and are scoped by
the authenticated `app_id` — a foreign app's document is indistinguishable
from a missing one (§2.3). The §5.7 per-IP gate runs **before** authentication
on every endpoint in this section.

### 4.1 `POST /v1/authorize` — mint a signed URL

Verify token → per-app rate limit → validate intent → mint → audit the mint
(fail-closed: a failed mint-audit write answers 503 rather than minting an
unaudited URL, §5.5).

Request body:

| Field | Type | Required | Notes |
|---|---|---|---|
| `method` | `"get"` \| `"put"` | yes | |
| `doc_id` | string | for `get` | Must be a live document of this app, else 404 |
| `size` | integer | for `put` | Must be ≤ the app's per-object cap, else 413; a fresh ULID doc_id is minted |
| `mime` | string | for `put` | Must be non-empty; validated only — not carried into the signature |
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
| `doc_id` | string | Existing id (`get`) or the freshly minted ULID (`put`) |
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

Sets `deleted_at`; the audit row commits **in the same transaction** (§6 — a
failed audit write rolls the delete back). Consequences:

- every later GET/list treats the document as nonexistent (uniform 404, §1.3);
- the doc_id stays taken — a replayed signed-PUT URL answers a typed 409
  forever (R2-A1);
- bytes survive the grace window (`DOKUMENQ_GC_GRACE_DAYS`, default 30 days,
  §9 Q6) and are reclaimed only by a GC sweep (§5.3);
- there is no restore endpoint in M1 — the undo window is operational (re-run
  before GC collects the row).

Response `200`: `{"id": <doc_id>, "deleted_at": <unix seconds>}`. Errors: 401,
uniform 404 (unknown/foreign/already-deleted), 429.

```sh
curl -X DELETE '<BASE_URL>/v1/documents/<DOC_ID>' -H 'Authorization: Bearer <APP_TOKEN>'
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

### 5.2 `POST /v1/internal/admin/apps` — register an app

Gates, in order: loopback peer (non-loopback → bare empty 404, token never
compared), then the admin bearer token (failure → 401 + `admin.reject` audit
row). Issues `app_id` + a 256-bit base64url secret **once** — the response
body is the only plaintext that ever exists; the manifest keeps the SHA-256
hash (§2.3).

Response `201`:

| Field | Type | Meaning |
|---|---|---|
| `app_id` | string | `app_<lowercase ULID>` |
| `secret` | string | The app's bearer secret — shown once |

```sh
curl -X POST 'http://127.0.0.1:8080/v1/internal/admin/apps' -H 'Authorization: Bearer <ADMIN_TOKEN>'
```

### 5.3 `POST /v1/internal/admin/gc` — trigger a GC sweep

Same gate shape as registration. Takes **no request parameters**: per-run
bounds are fixed constants — at most 500 documents collected, 50 000 objects
examined, 2 000 objects purged, 256 MiB freed per run, with a 1-hour mtime
stability guard that defers objects an in-flight publish may be writing. A
backlog unwinds across repeated runs; the summary reports what remains
(§3.2 refcounted GC, §9 Q6).

What a sweep does: hard-deletes soft-deleted documents past the grace window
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
| `documents_remaining` | boolean | Soft-deleted docs past grace still queued — re-trigger |
| `objects_truncated` | boolean | Listing/purge bounds truncated this run — re-trigger |
| `skipped_fresh` | integer | Orphans deferred by the mtime stability guard (collect on a later run, never lost) |

Not rate-limited (§5.7 enumerates app-facing surfaces only). Wrong method:
non-loopback answers the bare empty 404, loopback answers `405` +
`Allow: POST` as the operator's debugging hint (the internal-route
method-gate shape, §1.3 — shared with registration).

```sh
curl -X POST 'http://127.0.0.1:8080/v1/internal/admin/gc' -H 'Authorization: Bearer <ADMIN_TOKEN>'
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

Every typed error is a JSON body with a single `error` field:

```json
{ "error": "<message>" }
```

| Status | When | Body `error` |
|---|---|---|
| 400 | Malformed body/query/path | Specific message (e.g. `invalid cursor`, `upload body is empty`) |
| 401 | Missing/invalid app or admin token | `missing app token` / `invalid app token` / `invalid admin token` |
| 404 | Uniform not-found (§1.3) | `document not found` — body is byte-identical for every gated rejection and every route miss under `/v1/documents` and `/v1/o` |
| 404 | Bare route-miss / non-loopback internal probe | empty body, no `Allow` header (never references document state) |
| 405 | Wrong method | `Allow` header on loopback internal-admin probes; axum defaults elsewhere |
| 409 | Signed-PUT replay / duplicate doc_id | `document already exists` |
| 413 | Over-cap upload | `size exceeds the upload cap` |
| 415 | Unlisted Content-Type, or sniff mismatch | `unsupported media type` / `content does not match the declared type` |
| 429 | Rate limit exceeded | `rate limit exceeded` + `Retry-After` |
| 500 | Internal fault (details only in the log, §2.2) | `internal error` |
| 503 | Fail-closed audit write, unreadable manifest, missing credential row | `service temporarily unavailable` |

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
| `DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT` | 104857600 (100 MiB) | Must be > 0 |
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

1. **Signed-URL parameters** (§2.4): shipped URLs add three signed query
   parameters beyond the sketch — `d` (disposition, always present), `c`
   (collection), `s` (declared sha256) — all inside the MAC; `jti` is reserved
   but never minted in v1.
2. **Upload mime declaration** (§6/§5.3): the enforced declaration is the PUT
   request's own `Content-Type` header (allowlist-checked, sniffed); the
   `mime` field authorize requires for `put` intents is validated but not
   carried into the signature.
3. **Quotas** (§2.3): only the per-object cap (`max_upload_bytes` credential
   override, else `DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT`) is enforced — the
   aggregate `max_bytes`/`max_objects` quotas are not.
4. **Rate-limit surface** (§5.7): documents CRUD also carries a pre-auth
   per-IP bucket, and the per-subject upload bucket also applies to the
   app-token multipart upload (one budget across both upload paths) — the
   design named only authorize + byte endpoints and the signed PUT.
5. **GC trigger** (§6): the sweep takes no per-call parameters; per-run bounds
   are fixed constants with the summary reporting truncation for re-trigger.
6. **Media-type allowlist** (§5.3 "declared mime"): only `image/jpeg`
   (`image/jpg` normalizes), `image/png`, `image/gif`, `image/webp`,
   `application/pdf`, `application/zip`, `text/plain`, and
   `application/octet-stream` (passthrough, no sniff) are accepted; other
   declarations are a 415 before the body is read.
7. **No node targeting** (§2.4/§4.1): M1 is single-node; `POST /v1/authorize`
   always mints for the serving node (no owner-redirect hop).

---

## 10. Not yet shipped (M2+)

- **`kid`/signing-key rotation** — the per-node secret (§5.2) has no versioned
  key id or rotation runbook yet.
- **`quota_reservations` / aggregate quotas** — `max_bytes`/`max_objects`
  enforcement and reservation flow (§2.3; ahaqqu/RumaQ#384, #377).
- **Restore API** — the §9 Q6 30-day grace is operational only; no un-delete
  endpoint exists before GC collects the row.
- **Browser-transfer CORS/Range contract** — `/v1/o` serves full bodies with
  no `Range` support and no CORS posture (§2.4/§6).
- **Read grants** — `PUT /v1/documents/{id}/grants` and ACL enforcement (§6
  `read_grants`).
- **Cluster view** — `GET /v1/internal/cluster` registry/ring introspection
  (§6; M3).
- **Single-use signed URLs** — the `jti` nonce table (§2.4/§9 Q7) is built-in
  but off; `single_use=true` is a 400.
- **`prefix` list filter** (§6) — deferred until a consumer needs it.
- **Node targeting + one-hop authorize redirect** (§2.4/§4.1) — M3 multi-node.
