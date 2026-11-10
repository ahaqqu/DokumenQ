# Offline Sync Engine — client package spec (`clients/offline/`)

Status: **ADOPTED — in implementation** · 2026-11-07 · reviewed on PR #20
(findings A–O, all addressed here — §14) · E1 delivered (PR #28), E2
delivered (PR #30), E3 delivered (PR #31) ·
Charter: ahaqqu/RumaQ#504 (decision record) · ahaqqu/RumaQ#391 (storage
cutover) · depends on M1's API (DokumenQ#19).

## 0. Open questions for the owner (these gate E1)

Three decisions are the owner's, not this document's. E1 (#21) must not start
before OQ-2 and OQ-3 are answered — §13. *(Resolved: all three decided before
E1 started — OQ-3 = option (i) via PR #24, OQ-2 = option (b), OQ-1 = v1
plaintext as shipped (encryption stays the v2 flag); the options below are
kept as the decision record.)*

### OQ-3 — idempotency: client-chosen `doc_id` (server delta) or host reconcile?

**Why it is open:** §5.1's exactly-once claim cannot be built on M1 as it
stands, and RumaQ#504 already decided "client-generated receipt UUID (v4) as
the idempotency key … **server dedupes**". M1 contradicts that decision:

- `POST /v1/authorize` accepts `doc_id` in its body but **discards it for
  `put` intents** and mints a fresh ULID (`authorize.rs`:
  `Method::Put => util::new_ulid()`; API.md §4.1 "required — for `get`").
  The client's UUID can never become the server's `doc_id`.
- The byte path is **create-only**: a retried PUT is rejected with
  `409 document_exists` (DESIGN.md §6 "never a silent overwrite"; API.md §3.3
  step 5, whose comment states the model explicitly: *"doc_ids are fresh
  ULIDs minted per authorize, so a live-or-deleted row for the id means a
  replayed URL"*).
- The 409 body carries no digest, and the only read-back
  (`GET /v1/documents/{id}`) is app-token/host-side — so the client that lost
  the response cannot reconcile in DESIGN.md §8's sense.

Net effect today: a retry that re-authorizes mints a **new** id and creates a
**second document** (duplicate manifest row, duplicate host receipt); a retry
of the **same URL** fails forever. Neither is exactly-once.

**Option (i) — minimal M1.x server delta (recommended).**
*(a) The field.* The `put` intent of `POST /v1/authorize` gains an optional
`doc_id`; the field already parses today and is simply ignored for `put`, so
this is a use-it-when-present change, not a new request shape.
*(b) Validation.* Same canonical-field rules as the path segment (non-empty,
`|`-free, no control characters, ≤ 128 bytes) **plus** one explicit shape —
26-char Crockford-base32 ULID or 36-char RFC 4122 UUID — rejected as `400
bad_request` (never a 404, never silently replaced). The `documents.id` PK is
`TEXT`, so **no schema migration** is involved; the schema comment "ULID,
minted at authorize time" and DESIGN.md §4.1 must be amended to say
"app-supplied or minted".
*(c) The 409 payload.* The replay guard stays exactly as it is
(`document_exists` → `409`; the shipped M1 error code — this section's
original draft text said `document_id_taken`), and the 409 body gains the
existing object's `{doc_id, size, sha256, mime}` **only when
`documents.app_id` equals the signing app** — otherwise the same bare 409,
so there is no cross-app existence oracle (DESIGN.md §2.3/§5.2). Shipped as
proposed by the M1.x delta (DokumenQ#24): the same-app 409 carries
`error.existing {doc_id, size, sha256, mime}` (API.md §3.3/§7). The digest's source of truth is `documents`
(DESIGN.md §3.2 "authoritative"), where `sha256` is written at commit from the
streamed digest; `object_refs.sha256` is the same value by construction, so no
new bookkeeping is needed and no second read path is introduced.
*(d) Quota.* When the replay guard hits at mint time the object already
exists: either skip the reserve or keep it and let the existing
release-on-reject path settle it — say which in the delta PR.
*Cost:* one small PR in this repo (intent field + validation + 409 payload +
API.md/DESIGN.md lines + four tests: accepted, malformed, same-app 409 with
digest, foreign-app 409 bare); no migration.
*Risk:* `doc_id` becomes client-controlled, so (b) and (c) must be right, and
M1's "uniqueness by construction" invariant is replaced by the PK replay guard
which is already the authority (R2-A1) — a comment/doc change, not a code
change, but it must not be left lying.

**Option (ii) — weaken the guarantee, reconcile in the host.**
No server change; the engine records the server-minted `docId` per item, and an
unknown outcome becomes a `blocked(reconcile-required)` state that the host
resolves out-of-band (list by `since`/`prefix`, compare digests) before the
item is advanced or discarded.
*Cost:* zero server work, but a new host-side reconcile protocol, an engine
state for it, and host-side dedupe that RumaQ#504 says the server does.
*Risk:* a lost response can still produce a duplicate manifest row and a
duplicate receipt (content addressing dedupes disk, not the manifest); #504's
decision record has to be rewritten; and the engine can never claim
exactly-once, only "duplicate window documented".

**Recommendation: (i).** It is the only variant that keeps #504's recorded
decision, it removes a whole failure class from the client, and it is small.
**Owner decides.** Whichever is chosen is written into §5.1 and §13, and E1's
acceptance criteria in #21 are corrected to match.

### OQ-2 — queue ownership across account switches / shared devices

An item is captured by a *subject*; the queue outlives sessions. Nothing in a
subject-blind design can stop user A's queued receipt from syncing under user
B's fresh signature on a shared family phone (§7.2).

Minimum the engine does regardless (this part is a security invariant, not a
policy): bind each item to an opaque `ownerKey` at enqueue, pass it to
`Authorizer.authorize`, and let the host **fail closed** on mismatch — the item
becomes `blocked(identity)` and never uploads.

Policy options for the owner:
- **(a) clear on logout** — simplest, predictable; loses unsynced captures
  unless the UI blocks logout with a pending queue (or warns explicitly).
- **(b) hold + fail closed (recommended)** — items survive logout, stay
  `blocked(identity)` until that `ownerKey` signs in again on the device; the
  UI can offer "discard these". No cross-subject upload, no silent data loss.
- **(c) transfer on confirm** — an explicit user choice to hand the queue to
  the new user; requires host-side consent UI and is the only option that can
  move bytes across subjects *legitimately* — it must remain a deliberate act.

**Recommendation: (b).** **Owner decides.**

### OQ-1 — device-local encryption of queued bytes (relocated from §10)

Unchanged in substance: v1 plaintext IndexedDB with a documented threat model
vs. passphrase-encrypted v1 (WebCrypto non-extractable key, AES-GCM per blob;
cost: lost passphrase = lost queue, ~30% CPU on large blobs). The threat model
now explicitly covers **`metadata` as well as `blob`** (§10). Manager
recommendation remains v1 plaintext + v2 encryption flag. **Owner decides.**

## 1. Purpose

A **host-agnostic, browser-side TypeScript package** shipped from this repo
that lets any consuming app (RumaQ first, BayiQ next) offer **offline-first
file capture**: the user captures a file (document photo, grocery receipt)
while offline, it persists **on the device**, and it syncs to DokumenQ —
**byte-identical** always, and **exactly-once** for the object *and* the host's
metadata record subject to OQ-3 (with option (ii) it is at-least-once with a
documented duplicate window).

Why it lives here and not in a host app: the sync protocol (signed-PUT
semantics, idempotency, retry/backoff, integrity) is **this service's
contract** and must evolve with it in the same PRs; and the #391 thesis is
multi-app reuse — the second consumer gets offline capture for free.

## 2. Non-negotiable boundary (§2 of DESIGN.md)

**Apps authorize, the service serves.** The engine is mechanical transport:

- It **never** holds app tokens, never calls `POST /v1/authorize` itself,
  and never persists credentials, tokens, headers, or pre-signed URLs. Every
  signed URL is obtained **fresh at sync time** through an injected
  `Authorizer` and lives in a local variable for exactly one request.
- The **host** implements `Authorizer` however it likes (RumaQ: its own
  `/api`, which checks household authz in D1 and then calls `POST
  /v1/authorize` server-side with the app token). DokumenQ never learns
  about users, households, or hosts.
- The engine never talks to DokumenQ for anything else: no metadata reads, no
  `GET /v1/documents`, no admin surface, no health checks that carry
  credentials (§5.4).

### 2.1 The `Authorizer` contract (closed)

```ts
interface Authorizer {
  authorize(op: {
    method: 'PUT'
    docId?: string        // option (i) only: the client UUID to bind
    ownerKey: string      // opaque host identity captured at enqueue (§7.2)
    size: number          // == blob.size; becomes the signed `z=`
    mime: string          // must be on the server's §5.3 allowlist
    sha256: string        // host MUST sign it: completion verifies it (§6)
  }): Promise<{ url: string, docId: string }>
}
```

- **`docId` in the response is the document id the URL targets** — today a
  server-minted ULID, under OQ-3(i) the client UUID echoed back. The engine
  persists it as `serverDocId` and **never assumes it equals the queue `id`**
  (§4). This is what makes the contract valid under either OQ-3 option.
- **No `headers`, no cookies, no tokens.** The engine sends exactly
  `content-type` and `content-disposition`, derived from the item (§12); a
  host that needs anything else is outside this boundary.
- **Mint is per attempt.** The engine calls `authorize` immediately before each
  PUT (TTL is ≤ 300 s, default 120 s — DESIGN.md §2.4), and drops the URL as
  soon as the request settles. Nothing pre-signed is ever persisted (§11's
  storage scan).
- **Request options are pinned**, because DESIGN.md §2.6 turns on them:
  `credentials: 'omit'`, `mode: 'cors'`, `redirect: 'error'` (a redirect would
  carry a live capability elsewhere), `referrerPolicy: 'no-referrer'`
  (DESIGN.md §5.11), and `url` must be same-origin with the configured
  `config.baseUrl` before the request is made.

## 3. Package shape

```
clients/offline/
  src/index.ts        — public API (createOfflineQueue, types)
  src/queue.ts        — IndexedDB persistence + queue item schema
  src/engine.ts       — state machine, scheduler, retry/backoff
  src/upload.ts       — signed-PUT execution, integrity, idempotency
  src/multitab.ts     — leader election (Web Locks), BroadcastChannel mirror
  src/version.ts      — protocol/queue schema versioning
  test/               — Vite+ `vp test` (fake-indexeddb) + integration vs real instance
```

**Consumption mechanism is decided now, not in E1** (it is already implied by
RumaQ#504: "separately versioned, and its releases don't require RumaQ
releases"): the host consumes the package as a **version-pinned source
dependency** — a git dependency at an immutable SHA (or a `scripts/`-driven
sync, following this repo's existing contract-sync convention) — because this
repo is **private** (no public registry install) and RumaQ is a Worker app
that must resolve the source at build time. A published tarball/registry is
rejected for v1: it needs its own credentials and publishing lane before there
is a second consumer.

**Budgets.** The host's 250 KB gz (RumaQ#504) is a ceiling for the whole app,
not this package's budget. The engine must be a **lazy-loaded chunk**, and E1
publishes its measured gz size in CI from the first commit; the proposed
target is **≤ 25 KB gz** for the core (queue + state machine + upload) and
**≤ 45 KB gz** for E2's full surface. A number that is measured beats a
"lazy-loaded" claim.

Public API sketch (types, not code):

- `createOfflineQueue({ authorizer, ownerKey, storage?, clock?, logger?, config })`
- `queue.enqueue({ kind, file: Blob, mime, filename?, hashBytes?, metadata? }) → item`
- `queue.items()`, `queue.retry(id)`, `queue.discard(id)`, `queue.prune()`,
  `queue.clear()`, `queue.suspend(reason)`, `queue.onStateChange(cb)`
- `config: { baseUrl, maxUploadBytes, maxAttempts?, backoff?, concurrency? }`
- optional `hooks: { onCommitted(item) → Promise<void> }` — the host metadata
  hand-off (§5.2), required by any host that creates a record.

The item's `id` is generated **inside `enqueue`** and returned; the host never
supplies it (§4).

## 4. Queue item schema (IndexedDB store `dokumenq-offline-v1`)

| field | notes |
| --- | --- |
| `id` | **engine-generated UUID v4**, opaque queue identity; returned by `enqueue` |
| `serverDocId` | the DokumenQ `doc_id` the signed URL targets, from `authorize` — under OQ-3(i) it equals `id`; under (ii) it is the last minted id and an unknown outcome is `blocked(reconcile)` |
| `ownerKey` | opaque host identity captured at enqueue (§7.2, OQ-2) — never interpreted by the engine |
| `kind` | host-opaque string (`'document'`, `'receipt'`, …) |
| `blob` | the file bytes (IndexedDB Blob) |
| `mime` | the type to declare at authorize; **must be on the server's §5.3 allowlist** (§12) |
| `filename` | optional, ASCII-sanitized display name for `Content-Disposition` (§12) |
| `sha256` | computed at enqueue, re-verified once before the first attempt (§6) |
| `bytes` | `blob.size`, kept after the blob is pruned |
| `metadata` | host-opaque JSON (display name, kind-specific fields) — the HOST creates its metadata record; the engine never interprets it |
| `state`, `failure` | see §5.2/§5.3 (`failure = { class, code, message, retryAfter? }`) |
| `attempts`, `nextAttemptAt` | retry bookkeeping |
| `createdAt`, `committedAt`, `syncedAt` | timestamps (host displays); `committedAt` = bytes in, `syncedAt` = host acknowledged |
| `protocolVersion` | integer schema/protocol version for migrations (§9) |

`localStorage` is never used — files do not belong there. The queue asks
`navigator.storage.persist()` and surfaces `estimate()` to the host, but
neither is a storage guarantee: retention and eviction are handled explicitly
in §8.

## 5. Sync protocol

### 5.1 Idempotency (OQ-3)

The object is **always byte-identical** on retry: `sha256` is computed at
enqueue, the host signs it as `sha256=` in the authorize descriptor, and M1's
byte path **verifies it at completion** (API.md §3.3 step 14; DESIGN.md §2.4
"the optional declared `sha256` … is signed for the same reason"). A hash
mismatch is `400` and permanent — a different failure from a transport retry.

Exactly-once for the *document* depends on OQ-3:

- **Option (i):** the queue `id` is the `doc_id`; a retried PUT after a lost
  response answers `409 document_exists` **with the existing digest**, which
  the engine compares to its own. Equal → the item is committed (advance as if
  the 201 had arrived); different → `failure(permanent: conflict)`. That is the
  exactly-once property, and it needs no host round-trip.
- **Option (ii):** every attempt mints a fresh ULID, so an unknown outcome
  becomes `blocked(reconcile-required)` and the host resolves it; the engine
  never claims exactly-once, and §1/§11 say so.

**Re-enqueue and duplicate ids.** Re-enqueuing the same capture produces a new
queue `id` (and therefore a new document) — that is intended; the UI's
"already synced" check is the host's. Under option (i), `doc_id`s are taken
forever, including soft-deleted ones (the replay guard covers
`deleted_at IS NOT NULL`), so a discarded-then-recaptured item must mint a new
UUID rather than reuse the old one; `discard` therefore deletes the record
rather than resetting it (§8).

### 5.2 State machine

```
queued ─→ preparing ─→ uploading ─→ uploaded ─→ done
  │           │             │            │
  │           │             └─→ failed {retryable} ─(backoff)→ preparing
  │           ├─→ failed {permanent: schema | blob-missing}
  │           └─→ failed {blocked: quota | identity | reconcile | unsupported}
  └─→ failed {permanent: oversize}
                                  done ─→ (prune) → blob deleted, record kept
                    failed {permanent|blocked} ─→ discarded (blob + record deleted)
```

| from → to | trigger / guard |
| --- | --- |
| `queued → preparing` | leader holds the sync lock and `nextAttemptAt <= now` (§5.5) |
| `preparing → uploading` | `sha256` re-verified (first attempt only) **and** `authorize()` returned a URL |
| `uploading → uploaded` | `201` with `sha256` equal to the item's digest |
| `uploading → uploaded` | `409` reconciled as committed (OQ-3(i) only) |
| `uploading → failed{*}` | §5.3 table |
| `uploaded → done` | `hooks.onCommitted(item)` resolved — the host's create-if-absent succeeded |
| `uploaded → failed{retryable}` | `onCommitted` rejected/timed out; retried on the next open with backoff |
| any → `discarded` | `queue.discard(id)` (user action); deletes record + blob |

`uploaded` means **bytes are safely in DokumenQ**; `done` means **the host has
recorded them**. The gap between them is the one window where data exists but
is invisible to the user's app, so it must be durable: the engine keeps the
`uploaded` record (with `serverDocId`, `size`, `sha256`, `committedAt`) until
the host acknowledges, delivers `onCommitted` at-least-once across opens and
retries, and leaves the item in `uploaded` — never silently `done` — if the
host never answers.

**`retry(id)` semantics.** It clears backoff for `failed{retryable}` and
`failed{blocked}` (e.g. after the user frees quota or signs back in) and is a
**no-op returning the reason for `failed{permanent}`**. A permanent cause is
only re-evaluated by `retry(id, { force: true })`, which is reserved for host
configuration changes (a new allowlist, a raised cap); it re-runs the enqueue
checks before any network call.

### 5.3 Failure classes

Signed-PUT statuses (M1 API.md §3.3/§7) map as follows. Note the first row:
**a signed PUT never answers 401/403** — every signature failure is the
uniform, indistinguishable `404` (DESIGN.md §5.2, API.md §1.3).

| observed | class | handling |
| --- | --- | --- |
| `201` and `sha256` matches | success | → `uploaded` |
| `201` and `sha256` differs | permanent | corruption/engine bug; never re-upload |
| `409 document_exists` | reconcile | OQ-3(i): digest equal → `uploaded`; different → permanent(conflict). OQ-3(ii): `blocked(reconcile)` |
| `400` (digest/size field, malformed intent) | permanent | retrying cannot change the answer |
| `404` | **ambiguous** | one fresh `authorize()` and one immediate retry; then `retryable` (network/expired-signature class). **Never** permanent, and never read as "the doc is gone" — it is also the expired/tampered-signature answer |
| `413` at upload | blocked(quota) | the cap was checked locally at enqueue, so a 413 here is aggregate quota (§5.6) |
| `415` (signed `z`/`t` mismatch, unlisted mime, sniff mismatch) | permanent | descriptor cannot be satisfied by retrying |
| `429 rate_limited` | retryable | `nextAttemptAt = now + Retry-After` (must be honoured, ≥ 1 s) |
| `5xx`, `503` | retryable | disk watermark / audit-write failure are transient |
| `fetch` throws, or an opaque/no-CORS response | retryable(network) | a thrown `fetch` is **not** proof of offline; only the §5.4 probe distinguishes it |
| blob unreadable (evicted/corrupt) | permanent(blob-missing) | `retryable` here would loop forever (§8) |
| attempts exhausted | blocked(retry-exhausted) | user-initiated `retry(id)`, not silent discard |

Transport failures are classified by *this* table, never by
`navigator.onLine` (§5.4).

### 5.4 Triggers and connectivity

- **Triggers:** Background Sync where supported; **sync-on-open and
  sync-on-reconnect are mandatory fallbacks** (iOS Safari has no Background
  Sync; the Indonesian family audience is split, so the fallback is not
  optional). `online`/`offline` events and `navigator.onLine` are **hints**.
- **Probe:** no "cheap authorized HEAD" exists in v1 and this spec does not
  invent one. `HEAD /v1/o/{doc_id}` needs a **`get` signature for a live
  document** (API.md §3.1) — unobtainable for an unsynced item, absent from the
  `Authorizer` (which mints `put` only), audited as `object.head`, and charged
  to the per-IP byte bucket. The v1 signal is: hints + one no-CORS
  `GET /v1/healthz` (unauthenticated, rate-limit exempt — API.md §5.1) as a
  **reachability** hint only, whose opaque response cannot distinguish 200 from
  503 — plus the authoritative verdict from the upload attempt itself (§5.3).
  A genuine authorization probe would need a `get` intent in the `Authorizer`;
  it is explicitly **out of scope for v1**.
- **Background Sync mechanics:** the `sync` event fires in the **service
  worker**, a different JS context with its own IndexedDB client (§7.1).

### 5.5 Scheduling

- **Concurrency 1 per origin** (leader only, §7.1): one item in flight. M1
  limits make parallelism counter-productive — `/v1/authorize` is 60/min per
  app and the signed PUT is 20/min per subject, and the per-IP buckets are an
  aggregate ceiling until issue #10 lands (DESIGN.md §5.7, API.md §6).
- **Backoff:** exponential with full jitter, capped (default 30 s → 15 min),
  reset on success only. `Retry-After` always wins over the curve.
- **Drain policy:** on open/reconnect the leader drains oldest-first, one item
  at a time, re-authorizing per attempt; a 40-item backlog therefore takes
  minutes and will 429 partway — that is expected, resumable behaviour, not an
  error. No thundering herd on visibility change (a per-origin cooldown).
- **Attempt cap:** `config.maxAttempts` (default 8) → `blocked(retry-exhausted)`
  (§5.2), not permanent.

### 5.6 Size cap and quota

- **The cap is host config, not a discovery.** `config.maxUploadBytes` is
  supplied by the host from its own registration (RumaQ's vault pins ~10 MiB —
  DESIGN.md §8 — receipts may differ). The server default is 10 MiB with a
  100 MiB ceiling and a per-app override (API.md §5.3/§8, DESIGN.md §11), and
  per-app values change without notifying any client, so a hardcoded constant
  would rot.
- **Oversize fails at enqueue**: `file.size > config.maxUploadBytes` →
  `failed{permanent: oversize}` before the blob is stored, with the limit
  surfaced in the UI. Whole-file PUT only in v1; chunked/resumable is gated on
  a server-side chunk protocol (not in M1). This is a deliberate deviation from
  RumaQ#504's decision comment ("chunked upload with client-UUID idempotency
  keys"): M1 has no chunk protocol, and a 10 MiB whole-file PUT over a flaky
  link is retried from zero rather than resumed. Recorded here so the trade-off
  is visible; if the owner wants resumability in v1, it becomes an M1.x item
  alongside OQ-3(i), not an engine change.
- **`413` split:** both over-cap and quota answer `413 payload_too_large`
  (API.md §7), so the **phase** is the discriminator — the cap is checked
  locally at enqueue, therefore any 413 at upload is aggregate quota. Quota is
  **recoverable** (delete a document, raise the plan), so it is
  `blocked(quota)` — bytes and record retained, a distinct user-visible
  reason, and a working `retry(id)` after the user frees space. It is never
  `permanent`.

## 6. Integrity

- `sha256` at enqueue (WebCrypto), plus a **single** re-verify before the first
  attempt (the blob can be evicted/corrupted between sessions) — not before
  every retry: re-hashing a 10 MiB blob on each backoff step is a battery/CPU
  burn on exactly the network-poor devices this queue exists for.
- **Verification uses the `201` body, not an ETag.** M1's PUT response is
  `{doc_id, sha256, size, mime}` with **no `ETag`** (API.md §3.3; `ETag` is
  set only on GET/HEAD), and the post-upload `HEAD` alternative needs a `get`
  signature (§5.4). The engine compares the response `sha256` to the item's
  digest; a mismatch is `failed{permanent}`. The host signing `sha256=`
  additionally makes the **server** verify it at completion (§5.1).
- **Memory cost, stated:** WebCrypto `digest()` takes an `ArrayBuffer`, so
  hashing a 10 MiB capture peaks at roughly 2× the file (Blob + buffer) plus
  the copy `Blob.arrayBuffer()` returns. That is why the cap is enforced before
  the blob is stored, why verification happens once, and why
  `config.maxUploadBytes` is the real memory bound on a low-end device.

## 7. Multi-tab, service worker, and ownership

### 7.1 One uploader

- **Leader election: Web Locks** — one exclusive lock named per origin (not per
  item) acquired only for a **drain pass**, released between items; the leader
  syncs and mirrors state changes to followers over **BroadcastChannel**
  (mirroring only — it never elects).
- **Per-item claim**: the actual upload holds a short lock
  `dokumenq-offline-item-<id>` so a crashed leader cannot strand an item and a
  new leader can take over between items.
- **`enqueue` is lock-free**: IndexedDB transactions are already atomic, and
  holding the drain lock across a 10 MiB upload would block capture at exactly
  the wrong moment (the user photographing a receipt in a shop). "IndexedDB
  writes guarded by the same lock" is explicitly **rejected**.
- **No Web Locks (`navigator.locks` missing):** fall back to a
  compare-and-set `writerEpoch` + heartbeat claim in IndexedDB (its own small
  database, scoped to the queue's `storageId` — `dokumenq-offline-coord:<storageId>`
  — so same-origin queues over different storages never share one writer claim,
  R531-B4); if the heartbeat
  cannot be established either, **multi-tab sync is disabled** and surfaced
  (single-tab mode) rather than letting every tab upload.
- **Service worker contexts:** Background Sync fires a `sync` event in the SW,
  which is a second IndexedDB client and must not race a tab. v1 rule: the SW
  **wakes a client** (`clients.matchAll` + `postMessage`) and the leader does
  the work — the engine therefore needs no SW entrypoint. If a future version
  lets the SW sync directly, it must take the same `dokumenq-offline-sync` lock
  (`navigator.locks` is available in SW contexts on Chromium; Safari has no
  Background Sync anyway). This is the §12 "service-worker glue" the host
  implements.

### 7.2 Queue ownership and identity binding (OQ-2)

- Every item carries the `ownerKey` it was captured under; `enqueue` requires
  it (or the queue is constructed with it and frozen for the queue's lifetime).
- `Authorizer.authorize` receives it, so the host can compare it with the
  authenticated subject **before** minting. On mismatch the host rejects and
  the engine marks the item `failed{blocked: identity}` — it never uploads.
- The engine exposes `queue.suspend(reason)` / `queue.resume()` so the host can
  freeze syncing while no user is signed in, and `queue.clear()` for the
  logout policy the owner picks (OQ-2).
- The queue is per-origin; two hosts never share one (different app origins).
  The queue does **not** survive a host identity change silently: the engine
  emits a state change for every item that became `blocked(identity)` so the
  host UI can explain it.

## 8. Retention, cleanup, and eviction

`navigator.storage.persist()` is a hint (browsers may still evict; Safari
drops non-installed sites' storage after ~7 days of non-use), and `estimate()`
is display information. Retention is explicit:

| state | blob | record | owner / trigger |
| --- | --- | --- | --- |
| `queued`, `preparing`, `uploading`, `failed{retryable}` | keep | keep | engine |
| `uploaded` (awaiting host) | **delete after commit** | keep (`serverDocId`, `size`, `sha256`, `committedAt`) | engine, immediately after `201` |
| `done` | delete after a settle window (default 0 — the 201 is authoritative; a host that needs the bytes for preview says so) | keep metadata + `syncedAt` for display | engine |
| `failed{permanent}`, `failed{blocked}` | keep until the user acts | keep | engine; the reason is why it exists |
| `discarded` | delete | delete | engine (`queue.discard`) |

`queue.prune()` (host-scheduled: on open and after each drain) enforces the
table and is the only writer of deletions; the host can surface "N synced
items" and let the user trim history. With a 10 MiB cap and an unbounded history this is the
difference between a working PWA and the browser evicting the whole origin.

**Eviction is a first-class failure**, not a retry: an unreadable/zero-length
blob at `preparing` → `failed{permanent: blob-missing}` with a "re-capture"
action. Retrying an evicted blob loops forever (§5.3).

## 9. Versioning

`protocolVersion` is an **integer** stamped on every item; the store is
`dokumenq-offline-v1`; `src/version.ts` owns the rules, and they ship **in
E1**, because they constrain the schema that E1 writes:

- **Open the DB without a version** (`indexedDB.open(name)`, no argument) so
  the engine accepts whatever the browser has. Bumping the version is a
  one-way door: an older engine then fails with `VersionError` and the whole
  queue becomes unreadable, not merely unreadable-by-item. This is a real
  rollout case — after a deploy an old tab (old bundle) and a new tab share one
  IndexedDB.
- **Unknown-newer item:** never rewrite, never delete; mark
  `failed{blocked: unsupported}` and surface "update the app".
- **Never downgrade-write:** an older engine must not mutate a newer item's
  record; it can only mark it blocked.
- **Migrations** (structured rewrites between `protocolVersion`s) are E3 and
  must be idempotent + resumable; until one exists, an unknown version is
  refused rather than guessed. *E3 delivered the mechanism:* records older
  than the engine migrate stepwise at load (registry in `src/version.ts`),
  each step pure and stamp-gated (idempotent), one record = one atomic put
  (resumable across crashes); a below-current version with no registered
  step is refused, never guessed. No migration has ever shipped — E1, E2 and
  E3 all write `protocolVersion` 1, so records move across the milestones
  without any rewrite.

## 10. Threat model / device privacy (OQ-1)

- **Plaintext at rest.** Queued bytes sit in plaintext IndexedDB on the device
  — the same trust domain as the PWA's own caches — **and so does `metadata`**
  (receipt amounts, display names, filenames) plus digests/sizes (which
  identify known documents). The UI's disclosure must say so. OQ-1 covers
  whether v1 adds optional passphrase encryption.
- **No PII or secrets in engine logs.** The logger interface is injectable and
  hosts control retention; the engine never logs URLs, query strings (they
  carry a live signature — DESIGN.md §5.11), `metadata`, or file contents.
- **Fail closed, re-authorize.** Expired/tampered/malformed signatures answer
  the uniform `404` with an audit row server-side (DESIGN.md §5.2); the engine
  treats it as an authorization-refresh signal (§5.3) and never as a reason to
  persist tokens or widen what it sends.

## 11. Testing strategy

0. **Toolchain (its own CI job; E1 scope, amended after E3).**
   `.github/workflows/ci.yml` runs the Rust gates (`cargo fmt`/`clippy`/`test`/
   `deny`) and, **alongside them (never replacing)**, the `clients/offline`
   lane: **Bun** as the package manager (`bun.lock`,
   `packageManager: bun@1.4.0`, `bun install --frozen-lockfile` in CI — the
   lockfile is the pinned surface) and **Vite+** as the toolchain — `vp check`
   (oxfmt + oxlint + tsgo) is the type gate that replaced `tsc --noEmit`,
   `vp test` is Vitest 5 over fake-indexeddb, and Rolldown produces the §3
   bundle-size number. TypeScript is pinned to **7.0.2** — the same pin RumaQ
   carries — so editors, `tsc --noEmit` and the tsgolint engine `vp check`
   uses (`oxlint-tsgolint`, TypeScript Go 7.0) stay on one compiler
   generation. Node LTS stays the **runtime**: Bun installs, Node runs.
   Without this lane none of the rest of this section can run.
1. **Unit (`vp test` + fake-indexeddb):** every transition in §5.2, every row of
   §5.3 (including `409` reconcile and `429`+`Retry-After`), backoff/jitter,
   oversize-at-enqueue, quota-blocked-then-retried, eviction →
   `blob-missing`, prune, multi-tab lock behaviour, unknown-`protocolVersion`
   refusal, and the storage scan (no URL/token/header persisted).
2. **Integration (this repo's CI, real instance):** enqueue → simulate offline
   → flaky network → reconnect → byte-identical object server-side (`sha256`)
   → exactly one document for one queue item across a lost-response retry
   (this test is the OQ-3 gate: it fails today), one `onCommitted` per item
   under a flaky host stub, and a 20-item drain under the real per-subject
   bucket (429 + `Retry-After` path).
3. **Host e2e (later, in the consuming repo):** Playwright with network
   throttling — capture in airplane mode, kill the app, restore, verify sync;
   **and** a logout/login-as-another-user case asserting no cross-subject
   upload and a visible `blocked(identity)` item.

## 12. Host integration contract (what RumaQ implements)

- **`Authorizer`** against its `/api` (household authz in D1 → server-side
  `POST /v1/authorize` with the app token → short-TTL signed URL), passing
  `size`, `mime`, `sha256` (so completion verifies it) and the `ownerKey`
  check (§7.2).
- **App registration prerequisites:** the host's browser origin in
  `allowed_origins` (DESIGN.md §2.6). Missing it makes every upload fail at
  the **preflight** (bare `204`, no CORS headers — API.md §3.2), which surfaces
  in `fetch` as a `TypeError` indistinguishable from offline; the §5.3 table
  classifies that as retryable, so this is an operator-visible prerequisite,
  not a silent one. Say so in the integration guide.
- **Media types:** declare `mime` from the capture path, not from
  `Blob.type`; normalize anything not on the server's §5.3 allowlist
  (jpeg/png/gif/webp/pdf/zip/text/plain/octet-stream). **HEIC is not on it** —
  an iOS Photos-library pick must be transcoded (canvas → JPEG/WebP) before
  enqueue or it fails `415` permanently. Record the chosen quality setting.
- **Filename:** ASCII-sanitized `filename` for `Content-Disposition`
  (M1 does not parse RFC 5987 on upload; fallback is `upload.bin`); the
  human-readable name stays in the host's metadata.
- **Metadata record + hand-off:** create-if-absent keyed by the item's queue
  `id` (not the server's `doc_id`), invoked from `hooks.onCommitted`
  at-least-once and idempotently; reconcile on `409` per OQ-3.
- **UI:** capture surfaces, per-item state display (including
  `blocked(quota|identity)` and `blob-missing`), i18n (en/id), service-worker
  glue (§7.1). The engine is headless — no UX opinions.
- **Bundle:** lazy-loaded, separately versioned, inside the 250 KB gz budget
  with the §3 measured size reported in CI.

## 13. Implementation milestones

- **M1.x (only if OQ-3 = (i)) — DELIVERED (PR #24):** the authorize `doc_id`
  + 409-payload delta of §0. Precedes E1; small, reviewed like any API change
  (DESIGN.md §2.4/§4.1 and API.md updated in the same PR). For §0(d) the
  delta PR took the skip-the-reserve arm: an own-key re-authorize (live or
  soft-deleted row) is lease-free, with stale-lease renewal by upsert — so a
  reconcile authorize succeeds even at a full quota.
- **E1 — engine core — DELIVERED (PR #28):** package skeleton + **JS
  toolchain and CI lane** (§11.0), queue + schema (§4), state machine +
  failure classes (§5.2/§5.3), single signed PUT with the §6 integrity
  check, **versioning rules and unknown-version refusal** (§9), retention/
  prune (§8), unit tests, bundle-size report. PR against this repo.
- **E2 — sync triggers + resilience — DELIVERED (PR #30):** Background Sync +
  fallbacks and the SW wake rule (§7.1), backoff/`Retry-After`/drain policy,
  multi-tab + per-item claims, the quota/identity blocked states, integration
  tests vs a real instance.
- **E3 — hardening + docs — DELIVERED (PR #31):** protocol/queue
  **migrations** (§9 mechanism shipped; the registry is empty by fact — no
  schema change has ever shipped), README + integration guide for hosts
  (`clients/offline/README.md`, incl. the multi-queue-per-origin rules),
  API.md cross-reference (API.md §11), final bundle report.

Each milestone is its own PR, thermos-reviewed like every lane. OQ-2 and
OQ-3 were decided before E1 started (OQ-3 = option (i), delivered by PR #24;
OQ-2 = option (b), hold + fail-closed — the engine's `ownerKey` discipline,
§7.2). RumaQ integration waits for the cutover (M1 → owner deploy steps →
M2 drill → T8/#503 → embed).

**Follow-up outside this repo (owner-gate, unchanged by this PR):** DESIGN.md
has no component (§2.1) or milestone row (§8) for this engine — only §6's
client-module paragraph exists — so E1's PRs would cite this document alone.
A one-line §2.1 entry plus an E1–E3 row in §8 (or an "§8.1" pointing here)
should land with the next design-doc amendment.

## 14. Review findings → resolution (PR #20)

| id | severity | finding | resolution |
| --- | --- | --- | --- |
| A | Blocker | "idempotency without server changes"; `doc_id` ≠ client UUID; retried PUT 409s instead of rewriting; no digest to reconcile | §0 OQ-3 (both options, minimal M1.x delta spelled out), §5.1, §2.1 (`authorize` returns `docId`), §4 `serverDocId` |
| B | Blocker | queue has no owner; A's item syncs under B's signature on a shared phone; no clear/logout policy | §0 OQ-2, §4 `ownerKey`, §7.2, §11.3 test |
| C | High | `uploaded` vs `done` undefined; no durable hop for the host metadata record | §5.2 transitions + `onCommitted` contract, §3 API |
| D | High | taxonomy targets 401/403 that a signed PUT never returns; 409/413/415/429/503/404 unassigned | §5.3 full status table, §5.4, §12 (CORS case) |
| E | High | "verify response ETag / post-upload HEAD" — neither exists on the upload path; memory cost unstated | §6 (201 `sha256`, single re-verify, memory bound), §5.1 |
| F | High | request envelope lacks `mime` (mandatory, allowlisted, no HEIC) and `filename`; `docId` has two sources | §4 schema, §3 `enqueue`, §12 media/filename, §5.1 |
| G | Medium | `Authorizer.headers?` can smuggle long-lived credentials; fetch options unstated | §2.1 closed contract + pinned options |
| H | Medium | size cap has no source; `413` conflates cap/quota and quota is recoverable; no serialization/`Retry-After` | §5.6, §5.5 |
| I | Medium | "cheap authorized HEAD" probe is infeasible (get-signature, audited, rate-limited) | §5.4 |
| J | Medium | leader election misses the SW context, has no no-Web-Locks fallback, and its lock scope blocks capture | §7.1 |
| K | Medium | no retention/cleanup → blob leak; evicted blob retried forever | §8, §5.3 row |
| L | Medium | version/migration rules absent and deferred to E3 | §9, §13 (E1) |
| M | Medium | packaging deferred against #504's "separately versioned"; private repo; no engine budget | §3 |
| N | Medium | JS toolchain the repo did not have; no milestone owned it — **resolved in E1**, re-based on Bun + Vite+ in §11.0 | §11.0, §13 (E1) |
| O | Low | DESIGN.md has no §2.1/§8 place for the engine, so E1 has no §-link | §13 follow-up note |
