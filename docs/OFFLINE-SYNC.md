# Offline Sync Engine — client package spec (`clients/offline/`)

Status: **DRAFT for owner review** · 2026-11-07 · Charter: ahaqqu/RumaQ#504
(decision record) · ahaqqu/RumaQ#391 (storage cutover) · depends on M1's API
(DokumenQ#19).

## 1. Purpose

A **host-agnostic, browser-side TypeScript package** shipped from this repo
that lets any consuming app (RumaQ first, BayiQ next) offer **offline-first
file capture**: the user captures a file (document photo, grocery receipt)
while offline, it persists **on the device**, and it syncs to DokumenQ —
byte-identical and exactly-once — when connectivity returns.

Why it lives here and not in a host app: the sync protocol (signed-PUT
semantics, idempotency, retry/backoff, integrity) is **this service's
contract** and must evolve with it in the same PRs; and the #391 thesis is
multi-app reuse — the second consumer gets offline capture for free.

## 2. Non-negotiable boundary (§2 of DESIGN.md)

**Apps authorize, the service serves.** The engine is mechanical transport:

- It **never** holds app tokens, never calls `POST /v1/authorize` itself,
  and never persists credentials, tokens, or pre-signed URLs. Every signed
  URL is obtained **fresh at sync time** through an injected `Authorizer`
  and held in memory only until the request completes.
- The **host** implements `Authorizer` however it likes (RumaQ: its own
  `/api`, which checks household authz in D1 and then calls `POST
  /v1/authorize` server-side with the app token). DokumenQ never learns
  about users, households, or hosts.

## 3. Package shape

```
clients/offline/
  src/index.ts        — public API (createOfflineQueue, types)
  src/queue.ts        — IndexedDB persistence + queue item schema
  src/engine.ts       — state machine, scheduler, retry/backoff
  src/upload.ts       — signed-PUT execution, integrity, idempotency
  src/multitab.ts     — Web Locks + BroadcastChannel leader election
  src/version.ts      — protocol/queue schema versioning
  test/               — vitest (fake-indexeddb) + integration vs real instance
```

Published as source (host bundles it) or as a package — implementation
milestone E1 decides; no build-step ceremony before there is a second
consumer.

Public API sketch (types, not code):

- `createOfflineQueue({ authorizer, storage?, clock?, logger?, config })`
- `queue.enqueue({ kind, file: Blob, docId, metadata? }) → item`
- `queue.items()`, `queue.retry(id)`, `queue.discard(id)`, `queue.onStateChange(cb)`
- `interface Authorizer { authorize(op: { method: 'PUT', docId, size, sha256 }): Promise<{ url, headers? }> }`

## 4. Queue item schema (IndexedDB store `dokumenq-offline-v1`)

| field | notes |
| --- | --- |
| `id` | client-generated **UUID v4 — doubles as the DokumenQ `doc_id`** |
| `kind` | host-opaque string (`'document'`, `'receipt'`, …) |
| `blob` | the file bytes (IndexedDB Blob) |
| `sha256` | computed at enqueue, re-verified before upload |
| `metadata` | host-opaque JSON (display name, kind-specific fields) — the HOST creates its metadata record; the engine never interprets it |
| `state` | see §5 |
| `attempts`, `nextAttemptAt` | retry bookkeeping |
| `createdAt`, `syncedAt` | timestamps (host displays) |
| `protocolVersion` | schema/protocol version for migrations |

`localStorage` is never used — files do not belong there. The queue asks
`navigator.storage.persist()` and surfaces `estimate()` honestly.

## 5. State machine

```
pending → preparing → uploading → uploaded → done
   │           │            │          │
   │           │            └→ failed(retryable) → (backoff) → uploading
   │           └→ failed(permanent: oversize, quota, schema)
   └→ failed(permanent: user discard)
```

- **Idempotency without server changes:** `doc_id` IS the client UUID, so a
  retried `PUT /v1/o/{doc_id}` rewrites the same object key with
  sha256-verified identical bytes — byte-level retry is naturally
  exactly-once. The host dedupes its metadata record on the same UUID
  (create-if-absent semantics server-side in the host's D1).
- **Retry policy:** exponential backoff + jitter; attempts capped →
  `failed(permanent)` with a host-displayable reason. `retry(id)` resets.
- **Triggers:** Background Sync API where supported; **sync-on-open and
  sync-on-reconnect are mandatory fallbacks** (iOS Safari has no Background
  Sync — the Indonesian family audience is split, so the fallback is not
  optional). `navigator.onLine` is treated as a hint, never truth; the
  engine probes with a cheap authorized HEAD before declaring connectivity.
- **Size cap:** v1 uploads whole-file via signed `PUT /v1/o/{doc_id}` —
  files above the server's size cap go `failed(permanent)` at *enqueue*
  time (honest early UX, not after capture). Chunked/resumable upload is a
  future milestone gated on a server-side chunk protocol (not in M1).

## 6. Integrity

- sha256 at enqueue (WebCrypto), re-verified in `preparing` (the blob can be
  evicted/damaged), and the engine prefers verifying the response `ETag`
  when the server's ETag is content-derived; otherwise a post-upload `HEAD`
  size check. Mismatches → `failed(retryable)` (re-read the blob, not the
  network).

## 7. Multi-tab

Two tabs must not double-upload the same item: **Web Locks** (leader
election) with a **BroadcastChannel** fallback for state mirroring; the
leader syncs, mirrors broadcast state changes to followers. IndexedDB
writes are guarded by the same lock.

## 8. Threat model / device privacy (owner open questions)

- **Queued bytes sit in plaintext IndexedDB** on the device — the same
  trust domain as the PWA's own caches. **OQ-1:** should v1 add optional
  passphrase encryption (WebCrypto non-extractable key, AES-GCM per blob)?
  Cost: key-recovery UX (lost passphrase = lost queued receipts), ~30% CPU
  on large blobs. Manager recommendation: v1 plaintext + documented threat
  model, v2 encryption flag. **Owner decides.**
- No PII/secrets in engine logs; the logger interface is injectable and
  hosts control retention.
- Expired/tampered signatures fail closed server-side (M1 §1.3) — the
  engine treats 401/403 on upload as `failed(retryable)` with a fresh
  `authorize()` on the next attempt, never as a reason to persist tokens.

## 9. Testing strategy

1. **Unit (vitest + fake-indexeddb):** state machine, backoff, dedupe,
   quota/oversize paths, multi-tab lock behavior.
2. **Integration (this repo's CI):** the package runs against a **real
   DokumenQ test instance** (the M1 test-app pattern): enqueue → simulate
   offline → flaky network → reconnect → byte-identical object on the
   server (sha256), exactly one metadata-side effect at the host stub.
3. **Host e2e (later, in the consuming repo):** Playwright with CCO
  (network conditions) — capture in airplane mode, kill the app, restore,
  verify sync.

## 10. Host integration contract (what RumaQ implements)

- `Authorizer` against its `/api` (household authz in D1 → server-side
  `POST /v1/authorize` with the app token → short-TTL signed URL).
- Metadata-record creation keyed by the same UUID (create-if-absent).
- UI: capture surfaces, per-item state display, i18n (en/id), service-worker
  glue. The engine is headless — no UX opinions.
- Lazy-loaded in the host bundle (RumaQ's budget is 250 KB gz; the engine
  must not sit in the critical path).

## 11. Implementation milestones

- **E1 — engine core:** queue + state machine + single signed PUT + unit
  tests. PR against this repo.
- **E2 — sync triggers + resilience:** Background Sync + fallbacks,
  backoff/jitter, multi-tab, integrity verification, integration tests vs
  real instance.
- **E3 — hardening + docs:** protocol/queue versioning, README + integration
  guide for hosts, API.md cross-reference, bundle-size report.

Each milestone is its own PR, thermos-reviewed like every lane. E1 can start
once M1 merges (the API it codes against is then stable); RumaQ integration
waits for the cutover (M1 → owner deploy steps → M2 drill → T8/#503 → embed).
