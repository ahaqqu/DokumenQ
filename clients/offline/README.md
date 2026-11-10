# @dokumenq/offline — offline-first file capture for DokumenQ hosts

A host-agnostic, browser-side TypeScript package that lets a consuming app
(RumaQ first, BayiQ next) offer **offline-first file capture**: the user
captures a file while offline, it persists on the device, and it syncs to
DokumenQ byte-identical always and exactly-once for the object and the host's
metadata record. The engine is mechanical transport; **apps authorize, the
service serves**.

Spec: [`docs/OFFLINE-SYNC.md`](../../docs/OFFLINE-SYNC.md) (this package is
its §3 "package shape"). Server contract: [`docs/API.md`](../../docs/API.md)
— see its [offline-sync engine cross-reference](../../docs/API.md#11-offline-sync-engine-clientsoffline--contract-cross-reference)
for the endpoint-by-endpoint mapping. Architecture: `docs/DESIGN.md`.

Delivered: E1 core (PR #28), E2 triggers + resilience (PR #30), E3 hardening

- docs (this package's migrations + this guide).

---

## 1. Install

The package is consumed as a **version-pinned source dependency** — sources
resolved at an immutable commit SHA of this repo (this repo is private; there
is no registry, OFFLINE-SYNC.md §3). Either mechanism works:

- a **scripts-driven sync** into the host tree (the repo's existing
  contract-sync convention): copy `clients/offline/src` at a pinned SHA into
  the host repo and commit the result; or
- a **git-subdirectory dependency** resolved by the host's tooling (a plain
  `github:` specifier cannot target a subdirectory on its own).

Zero runtime dependencies; TypeScript sources are the export target
(`exports: "." → ./src/index.ts`) — the host's bundler compiles them.
**Lazy-load it** — the engine is a chunk, not a startup dependency (measured
size is CI-gated: ≤ 45 KiB gz full surface; currently 13.5 KiB gz).

## 2. The boundary — the hard rule

> **The engine NEVER holds tokens, credentials, or pre-signed URLs.**
> Authorization is injected per-operation: every signed URL is obtained
> fresh at sync time through your `Authorizer`, lives in a local variable
> for exactly one PUT, and is dropped when the request settles. Nothing
> pre-signed is ever persisted, logged, or mirrored.

What this means concretely:

- The engine never calls `POST /v1/authorize` and never sees your app
  token. Your **backend** owns the token; your **browser code** owns the
  user session; the `Authorizer` is the seam between them.
- The engine sends exactly two headers on the PUT — `content-type` and
  `content-disposition` — with pinned fetch options (`credentials: 'omit'`,
  `mode: 'cors'`, `redirect: 'error'`, `referrerPolicy: 'no-referrer'`) and
  refuses any signed URL whose origin differs from `config.baseUrl`.
- Config keys or values shaped like credentials (`appToken`, `authorization`,
  `mac=…`, bearer strings) throw at construction; the config shape is closed.
- A signed URL is **per-attempt**: the engine re-authorizes immediately
  before every PUT (URL TTL is ≤ 300 s), so a retry never replays an old
  capability.

Example wiring (the RumaQ shape — a host `/api` route that checks the
household session server-side, then mints):

```ts
// ---- HOST BROWSER CODE ----------------------------------------------------
import { createOfflineQueue, IdentityMismatchError } from "@dokumenq/offline";

const queue = await createOfflineQueue({
  ownerKey, // opaque host identity captured at login (§7.2)
  config: { baseUrl: "https://dokumenq.example.com", maxUploadBytes: 10 * 1024 * 1024 },
  hooks: { onCommitted: createReceiptRecord }, // host metadata hand-off (§5.2)
  authorizer: {
    // Called by the engine immediately before EVERY upload attempt.
    async authorize(op) {
      const res = await fetch("/api/dokumenq/authorize", {
        method: "POST",
        headers: { "content-type": "application/json" }, // session cookie rides here — NOT in the engine
        body: JSON.stringify(op), // { method:'PUT', docId, ownerKey, size, mime, sha256 }
      });
      if (res.status === 403) throw new IdentityMismatchError(); // ownerKey ≠ signed-in subject → fail closed (§7.2)
      if (!res.ok) throw new Error(`authorize failed: ${res.status}`);
      const { url, docId } = await res.json(); // signed URL lives in THIS local variable only
      return { url, docId };
    },
  },
});

// ---- HOST BACKEND (/api/dokumenq/authorize) -------------------------------
// 1. Authenticate the session (cookie) and resolve the subject.
// 2. Compare the op.ownerKey with the authenticated subject; mismatch → 403
//    (the engine marks the item blocked(identity) and never uploads, §7.2).
// 3. Server-side: POST https://dokumenq.example.com/v1/authorize with the
//    APP TOKEN (Bearer) and the op fields (method put, doc_id, size, mime,
//    sha256, subject). The app token never leaves the server.
// 4. Return { url, docId } from the authorize response to the browser.
```

The engine never learns about users, households, or hosts, and never talks
to DokumenQ for anything but the byte PUT (plus the unauthenticated
`/v1/healthz` reachability probe, §5.4). No metadata reads, no
`GET /v1/documents`, no admin surface.

## 3. Quick start

```ts
const queue = await createOfflineQueue({
  ownerKey,
  config: { baseUrl: "https://dokumenq.example.com", maxUploadBytes: 10 * 1024 * 1024 },
  hooks: {
    // Delivered AT-LEAST-ONCE until it resolves; make it an idempotent
    // create-if-absent keyed by item.id (NOT the server doc_id, §12).
    onCommitted: async (item) => {
      await db.receipts.upsert(item.id, item.metadata);
    },
  },
  authorizer, // §2 above
});

const item = await queue.enqueue({
  kind: "receipt",
  file: fileBlob, // ≤ config.maxUploadBytes, checked before storage (§5.6)
  mime: "image/jpeg", // must be on the server allowlist (see §5 below); HEIC is NOT
  filename: "receipt-2026-11.jpg", // ASCII-sanitized for Content-Disposition; display name goes in metadata
  metadata: { total: 42000 }, // host-opaque JSON, stored plaintext on the device (§10)
});

queue.onStateChange((change) => render(change.item)); // enqueue | transition | discarded
```

That is the whole capture path. Syncing is automatic: sync-on-open,
sync-on-reconnect (online hint + a credential-free `/v1/healthz` probe), a
cooldown-gated visibility trigger, Background Sync where supported, and the
service-worker wake message (§4 below) all funnel into the leader-gated
drain (one item in flight, oldest-first, exponential full-jitter backoff
30 s → 15 min with `Retry-After` always winning, attempt cap 8 →
`blocked(retry-exhausted)`).

Public surface (full types ship with the package): `enqueue`, `items`,
`retry(id, {force}?)`, `discard(id)`, `prune()`, `clear()`, `suspend(reason)`,
`resume()`, `sync()`, `storageEstimate()`, `onStateChange(cb)`, `status()`,
`dispose()`.

## 4. Host capabilities

Every browser-API touchpoint enters through an injectable provider seam
(`providers` option): `undefined` = feature-detected default, an explicit
implementation, or `null` = disabled.

| Capability                                                                       | Default                                                            | Required? | Notes                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------ | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Storage** (`storage`)                                                          | IndexedDB database `dokumenq-offline`, store `dokumenq-offline-v1` | no        | Implement `QueueStorage` to wrap your own durable store. Records are full `QueueItem`s; the layer has no opinion on state. `localStorage` is never used.                                                                                                                                                               |
| **Locks** (`providers.locks`)                                                    | `navigator.locks` (Web Locks)                                      | no        | Leader election. Without Web Locks the engine falls back to a compare-and-set `writerEpoch` + heartbeat claim in IndexedDB, and degrades to surfaced single-tab mode if even that fails (`status().multiTab.mode`).                                                                                                    |
| **Broadcast** (`providers.broadcast`)                                            | `BroadcastChannel('dokumenq-offline:<storageId>')`                 | no        | State mirror to other tabs (mirroring only — it never elects).                                                                                                                                                                                                                                                         |
| **Network**                                                                      | `fetch` + `config.baseUrl`                                         | **yes**   | The server's CORS allowlist MUST contain your browser origin at app registration (`allowed_origins`, API.md §5.3). Missing it makes every upload die at preflight as a `TypeError` — indistinguishable from offline — so items loop retryable forever. This is an **operator-visible prerequisite**, not a silent one. |
| **Authorizer**                                                                   | —                                                                  | **yes**   | §2 above. The closed contract: `authorize(op) → { url, docId }`.                                                                                                                                                                                                                                                       |
| **Background Sync** (`providers.backgroundSync`)                                 | `navigator.serviceWorker` sync, feature-detected                   | no        | Optimization only; the open/reconnect fallbacks are the guarantee (iOS Safari has none).                                                                                                                                                                                                                               |
| **Connectivity / visibility** (`providers.connectivity`, `providers.visibility`) | `window online` / `document.visibilitychange`                      | no        | Hints only — transport failures are classified by the §5.3 table, never by `navigator.onLine`.                                                                                                                                                                                                                         |
| **Clock / logger / wakeup** (`clock`, `logger`, `providers.wakeup`)              | `Date`/`setTimeout`, silent logger                                 | no        | Injectable for tests; bridge wakeups to other scheduling primitives if you host one.                                                                                                                                                                                                                                   |

**Service-worker glue (host-implemented, §7.1):** Background Sync fires in
the SW — a second IndexedDB client that must not race a tab. The v1 rule is
_the SW wakes a client; the leader does the work_. In your SW's `sync`
handler:

```js
self.addEventListener("sync", (event) => {
  if (event.tag !== "dokumenq-offline-sync") return; // the engine's tag
  event.waitUntil(
    (async () => {
      const clients = await self.clients.matchAll({ type: "window" });
      if (clients.length > 0) clients[0].postMessage({ type: "dokumenq-offline-wake" });
    })(),
  );
});
```

The page-side intake is auto-installed; it re-enters `queue.sync()`.

**Initialization order:**

1. Register the app + browser origin with DokumenQ (admin surface,
   API.md §5.3) — `allowed_origins` includes your origin, `max_upload_bytes`
   matches the `config.maxUploadBytes` you will pass.
2. At app startup (after the user session is known): `await
   createOfflineQueue(...)` — async because storage opens and stored records
   load, migrate (§6 below), and crash-recover here. The sync-on-open drain
   fires detached; creation never blocks on the network.
3. Wire UI to `onStateChange` / `status()`; re-suspend after login-state
   changes if no user is signed in (`suspend(reason)` freezes syncing,
   enqueue still works — §7.2).
4. On teardown (SPA route-level unmount, tests): `await queue.dispose()` —
   clears the wakeup timer, stands the leader down, waits for an in-flight
   attempt (bounded by `config.uploadTimeoutMs`), closes storage. Do not
   dispose from inside `onCommitted`.

## 5. Media, filenames, and the server contract

- **Mime is declared from the capture path, not `Blob.type`**, and must be
  on the server allowlist: `image/jpeg` (`image/jpg` normalizes),
  `image/png`, `image/gif`, `image/webp`, `application/pdf`,
  `application/zip`, `text/plain`, `application/octet-stream`. **HEIC is not
  on it** — an iOS Photos-library pick must be transcoded (canvas → JPEG/WebP)
  before `enqueue` or it fails permanently with 415.
- **Filename** is ASCII-sanitized for `Content-Disposition`; the
  human-readable name lives in your `metadata`.
- The queue `id` (engine-generated UUID v4, lowercase — the server's
  canonical UUID form) doubles as the client-chosen `doc_id` under OQ-3(i):
  the server binds it, the authorize response echoes it canonically (ULID
  upper, UUID lower), and a lost response reconciles through the 409 payload
  (`error.existing.sha256` equal → already-synced) — exactly-once without a
  host round-trip. Re-enqueueing the same capture mints a NEW id and a NEW
  document by design; the "already synced?" check is yours.
- Statuses map to failure classes per OFFLINE-SYNC.md §5.3; the API.md
  cross-reference section maps each endpoint row to the engine behavior.

## 6. Upgrading across milestones (E1 → E2 → E3)

Every item carries an integer `protocolVersion` (currently `1` — the only
version any shipped engine has ever written). The upgrade path:

- **No rewrite needed.** E1 (#28), E2 (#30) and E3 records are
  schema-compatible: an E3 engine opens an E1- or E2-written queue directly;
  nothing migrates because nothing differs.
- **Old tab + new tab during a deploy window** (both bundles share one
  IndexedDB): the older engine never rewrites or deletes records it does not
  know — an unknown-version record surfaces as `blocked(unsupported-version)`
  in memory only, so a newer engine (after the app updates) processes it.
  Never downgrade-write (OFFLINE-SYNC.md §9).
- **Future bumps:** when a version bump ships, its migration steps ship in
  the same PR (the `MIGRATIONS` registry in `src/version.ts`), and the
  engine applies them at load — stepwise, idempotent (each step runs only on
  records stamped at exactly its `from` version), resumable (one record = one
  atomic put; a crash between records resumes at the next load). A record
  whose gap has no registered step is refused, never guessed.

Hosts do nothing for this: upgrade the dependency SHA and open the queue.

## 7. Multiple queues on one origin

**Default: one queue per origin.** OFFLINE-SYNC.md §7.2 — the queue is
per-origin; two hosts never share one. Multiple queues per origin (two host
apps embedded in one SPA, per-account splits) are only safe with **explicit
coordination isolation** — the engine's per-origin surfaces are keyed by
identity, and two queues that share one scope will fight or starve:

| Surface                                | Scope key                                                                | Multi-queue requirement                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Mirror channel                         | `dokumenq-offline:<storageId>` (from `QueueStorage.storageId`)           | Each queue needs a DISTINCT `storageId` — give each queue its own IndexedDB database name (`createIndexedDbStorage('dokumenq-offline-<app>')`) and the channel separates automatically. Same-origin queues over different storages then never cross-adopt records.                                                                                                                                                                                                 |
| Web Locks sync lock                    | `dokumenq-offline-sync` (fixed per origin)                               | Shared by default: browser-enforced, so queues never drain concurrently — they serialize. That matches §5.5's one-uploader-per-origin posture (per-app authorize is 60/min, per-subject PUT 20/min). If you need independent concurrency, inject per-queue `LockProvider`s with queue-distinct names and accept the rate-limit budget hit.                                                                                                                         |
| Web Locks item claim                   | `dokumenq-offline-item-<id>`                                             | Ids are UUIDs — collision-free across queues. Nothing to do.                                                                                                                                                                                                                                                                                                                                                                                                       |
| Epoch-fallback claim                   | coordination DB `dokumenq-offline-coord:<storageId>`, claim key `writer` | Auto-scoped like the mirror channel (R531-B4): with DISTINCT `storageId`s the auto-created coordination DB separates per queue and neither starves the other. A DELIBERATELY shared claim (queues that must treat each other as tabs of one queue) pins the legacy name: `createIndexedDbCoordinationStorage('dokumenq-offline-coord')` — without Web Locks, two queues sharing one claim row stand each other down (one starves while the other's claim is held). |
| Broadcast when `storageId` is absent   | `dokumenq-offline:default` (shared)                                      | A host with custom unnamed backends MUST pass an explicit, distinct `providers.broadcast` per queue — otherwise the queues cross-adopt each other's records.                                                                                                                                                                                                                                                                                                       |
| Epoch claim when `storageId` is absent | `dokumenq-offline-coord:default` (shared)                                | Same rule as the unnamed mirror channel: custom backends without a `storageId` share one writer claim unless each queue injects its own `providers.coordination` (`createIndexedDbCoordinationStorage('<distinct-name>')`).                                                                                                                                                                                                                                        |

Also per queue: its own `ownerKey` discipline (each queue maps to its own
DokumenQ app registration and authorizer route), and its own UI surface.
`status()` is per instance — aggregate across queues yourself.

## 8. Operational notes

- **Retention is explicit (§8):** the blob is deleted the moment bytes are
  committed; `prune()` enforces the table — **and you schedule it**: the
  engine never calls it on its own, so call it on open and after drains.
  `done` records keep metadata + `syncedAt` for display; failed records
  keep everything until the user acts (`discard`). A queue that never
  prunes will eventually get the whole origin evicted by the browser.
- **Eviction is a first-class failure:** an unreadable/zero-length blob at
  `preparing` → `failed{permanent: blob-missing}` with a "re-capture"
  action — never retried.
- **Logout policy (OQ-2):** recommended is hold + fail-closed — items
  survive logout, stay `blocked(identity)` until that `ownerKey` signs in
  again (the Authorizer rejects on mismatch; the engine never uploads);
  offer the user "discard these". `clear()` deletes every record for the
  reset-to-empty variant. The engine never moves bytes across subjects.
- **No PII or secrets in logs:** the injectable logger receives no URLs, no
  query strings, no metadata, no file contents — never log those host-side
  either.
- **Plaintext at rest:** queued bytes AND metadata sit in plaintext
  IndexedDB (§10, OQ-1); the UI's disclosure must say so.

## 9. Development

The lane is **Bun + Vite+** (OFFLINE-SYNC.md §11.0): Bun is the package
manager, Vite+ (`vp`) is the toolchain. Node LTS stays the _runtime_ — Bun
installs, Node runs the CLIs — so no global `vp` install is needed; `bun run`
resolves the local one.

```sh
cd clients/offline
bun install                # package manager (bun.lock); add --frozen-lockfile in CI
bun run check              # vp check: oxfmt + oxlint + tsgo type-check (--deny-warnings)
bun run test               # vp test: Vitest 5 unit suite (fake-indexeddb)
bun run size               # §3 bundle gate (Rolldown + gzip; fails over 45 KiB)
bun run test:integration   # vs a REAL server: DOKUMENQ_TEST_SERVER_BIN=<bin> or cargo build
```

`vp check` is the whole static gate: formatting (oxfmt), lint rules (oxlint)
and types (tsgolint / TypeScript Go) in one pass — it replaces the old
`tsc --noEmit` + ad-hoc formatting. `bunx vp check --fix` applies the safe
fixes.

`typescript` is a devDependency pinned to **7.0.2**, the same pin RumaQ
carries: the type-checking engine inside `vp check` is TypeScript Go 7.0
(`oxlint-tsgolint`), so the explicit pin keeps your editor, `bunx tsc --noEmit`
and CI on one compiler generation instead of drifting with whatever a
transitive dependency hoists. `bunx tsc --noEmit` is the direct check if you
want the compiler's own output.

Consumption is source-level; there is no build step in this package (the size
report builds only to measure).
