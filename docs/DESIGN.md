# DokumenQ — Architecture Design

| | |
|---|---|
| Status | Draft — owner sign-off requested on amendment 1 (§9.1) |
| Revision | 1 (2026-11-04) — deployment contract, browser transfer, cluster model, security hardening |
| Charter | ahaqqu/RumaQ#391 (generic self-hosted file/attachment service) |
| First consumer | RumaQ document vault (ahaqqu/RumaQ#388, MVP in PR #399) |
| Repo | ahaqqu/DokumenQ (owner will make private) |
| Scope | Design only. No implementation lives in this document. |

DokumenQ is a standalone, self-hosted file/attachment service for all of the owner's apps.
The division of labor is fixed: **apps authorize, DokumenQ serves.** Apps keep their own user
model and access rules; DokumenQ keeps bytes, metadata, and enforcement of what apps mint.
Clients (browsers) transfer bytes directly to/from DokumenQ — no app-side proxy hop.

---

## 1. Goals and non-goals

### Goals (from #391)

- **Generic multi-app service**: RumaQ vault first, BayiQ and future apps after. One service,
  one hardening effort, one ops model.
- **Secure**: private-by-default, every byte access authenticated via signed URLs, every
  operation audited, TLS mandatory.
- **Fast**: clients hit DokumenQ directly; bytes never detour through an app Worker.
- **Easy to use**: small API surface; a new app integrates in under an hour using a ~100-line
  client module.
- **Migration-first**: moving the data root from one VPS to another is a documented, drilled
  runbook — not tribal knowledge.
- **Multi-VPS scaling**: multiple nodes can store files behind a static node registry +
  consistent hashing; rebalancing reuses the migration tooling.
- **Self-contained data root**: plain files + SQLite under one env-driven root; rsync-portable;
  off-box backups are an acceptance criterion.

### Non-goals (v1)

- Public/unauthenticated share links (later, opt-in, expiring).
- Image processing, thumbnails, resize, OCR, content search/indexing.
- Replication or erasure coding — single copy per shard + off-box backups. Revisit when a real
  availability requirement appears.
- Distributed filesystems / consensus stores (Gluster, SeaweedFS, MinIO, Postgres). One binary,
  one disk layout, one-person ops.
- Understanding users/households/plans. DokumenQ never interprets `subject` values; they are
  opaque strings owned by the calling app.

## 2. Architecture overview

### 2.1 Components

```
 Browser                          App backend (e.g. RumaQ Worker)
    │  1. upload/list/delete via app API    │
    │◄─────────────────────────────────────►│  (authn + authz + ACL decision live here)
    │                                       │
    │  2. POST /v1/authorize (app token,    │
    │     subject, intent)                  │
    │                            ┌──────────▼──────────┐
    │                            │      DokumenQ       │  validate app token, quota,
    │  3. short-TTL signed URL ◄─┤  (VPS, TLS: nginx)  │  ring/manifest lookup, mint URL,
    │◄───────────────────────────┤  systemd unit       │  audit the mint
    │                                       └──────────┬──────────┘
    │  4. GET/PUT bytes directly                       │
    ├─────────────────────────────────────────────────►│  verify HMAC signature,
    │◄─────────────────────────────────────────────────┤  stream bytes, audit the op
```

One stateless service binary per node, fronted by a TLS reverse proxy. State is entirely on
disk: a content-addressed object store plus one SQLite manifest.

### 2.2 Trust model — "apps authorize, service serves"

- The app authenticates its user, decides authz (household ACL, plan limits, whatever), then
  calls DokumenQ to mint a **short-lived signed URL** scoped to method (GET or PUT), object,
  app, and subject.
- DokumenQ validates the app token on `/v1/authorize`, validates the HMAC signature on byte
  endpoints, and fails closed: expired, tampered, or wrong-node signatures are rejected and
  audited.
- Subjects are opaque. For RumaQ that is a household/user identifier; DokumenQ only echoes it
  into metadata and audit rows.

### 2.3 Multi-app tenancy

- App registration is an admin operation that issues `app_id` + a 256-bit secret **once**
  (shown at creation, stored only as a SHA-256 hash — acceptable for high-entropy tokens).
  Revocation = revoked_at timestamp; rotation = issue new credential, revoke old.
- Every request is scoped by `app_id`. Cross-app access to metadata or bytes is 404 — a foreign
  app's object is indistinguishable from a missing one (same no-existence-leak rule RumaQ's
  vault applies between households).
- Per-app quotas (`max_bytes`, `max_objects`, `max_upload_bytes`) are enforced at
  `/v1/authorize` and again at PUT completion — quota is the premium lever later (#384/#377).
  Amendment 1 makes the authorize check a **reservation**: it writes a `quota_reservations`
  row that completion settles and GC releases, so concurrent uploads cannot overshoot the
  limit between check and commit (§3.2, §6). Quota counts logical bytes, not deduped disk.
- Optional `collection` label (opaque string, e.g. `vault`) lets an app partition its objects
  without DokumenQ interpreting them.

### 2.4 Signed-URL flow

1. App backend: `POST /v1/authorize` with its bearer token, body: intent
   (`get` existing doc id, or `put` upload descriptor: size, mime, optional sha256),
   `subject`, `ttl` (capped), optional `disposition`.
2. DokumenQ: verify token → quota → locate the object (manifest for existing, consistent-hash
   ring for new) → mint.
3. Signed URL:
   `https://<node>/v1/o/<doc_id>?m=get|put&e=<unix>&a=<app>&u=<subject_tag>[&k=<kid>][&jti=…][&c=…][&s=…][&z=…][&t=…]&d=inline|attachment&mac=<b64url>`.
   `mac = HMAC-SHA256(signing_key(kid), canonical)`, where `canonical` is the `|`-joined
   sequence
   `kid|node_id|doc_id|method|expiry|app_id|subject_tag[|jti][|collection][|sha256][|size][|mime]|disposition`.
   The string is unambiguous by construction:
   - the field order is fixed; optional fields are present exactly when their query
     parameter is present, and *every* parameter is covered by the MAC. A URL carrying a
     duplicate key is rejected as malformed, so adding, removing or reordering a parameter
     invalidates the signature;
   - every field is non-empty, `|`-free, control-char-free and ≤ 128 bytes after percent
     decoding; `sha256` is 64 lowercase hex, `size` is decimal digits, `mime` is the
     normalized canonical type (aliases resolved, e.g. `image/jpg` → `image/jpeg`);
   - the path segment and every query value are percent-encoded with the RFC 3986
     unreserved set at mint and decoded before validation at verify, so `?`, `#`, `&`,
     space, `%` and `/` cannot split path, query or fragment.

   `size` and `mime` are signed (amendment 1) so the upload descriptor declared at
   `/v1/authorize` is **enforced** at PUT completion: a body whose length differs from
   `z`, or whose sniffed type differs from `t`, is rejected — the descriptor can no longer
   be widened by the browser. `collection` and the optional declared `sha256` are signed
   for the same reason.

   `subject_tag` is a truncated HMAC of the subject so audit can correlate without putting
   raw user identifiers into URLs or logs. It is keyed by a purpose-separated
   subject-tag key (§5.12), not the signing key, so signing-key rotation does not rewrite
   audit identity across a rotation.

   TTL ≤ 300 s (default 120 s). `kid` names the signing-key epoch: the service accepts the
   current epoch and the previous one for one TTL window, so rotation is a deploy-step,
   not a flag day (§5.12). Single-use (`jti`) is optional per app and off in v1 (§9 Q7);
   when enabled it must be atomic — `INSERT … ON CONFLICT DO NOTHING`, with a conflict
   treated as replay — never a check-then-insert race.

4. Browser transfers bytes directly. DokumenQ verifies, serves/receives, streams (no full
   buffering), audits.

Node targeting: a signature is only valid on the node named in the canonical string, and
each node carries its own public hostname (`DOKUMENQ_BASE_URL`) — so multi-node requires
the per-node subdomains from §9 Q3 as a **prerequisite**, not a later nicety (§4.1).
The v1 cluster does not redirect peers: the control plane mints for every node using
per-node derived keys (§5.12), so `/v1/authorize` answers on the canonical hostname for
any document and the app token never crosses a node boundary. The §9 Q2 one-hop redirect
is therefore not on the v1 path; it remains the fallback for a future peer-to-peer mode.

### 2.5 Reverse proxy, client identity and admin isolation — nginx

**Recommendation: nginx**, not Caddy. The vps repo already automates nginx vhosts + certs for
existing services; a second proxy stack on the box means a second automation path for zero
gain. Byte path v1: nginx terminates TLS and proxies to the service, which streams from
disk. If throughput ever demands it, GET responses can switch to `X-Accel-Redirect` (service
still validates the signature, nginx serves the file) — the fanout layout below is already
X-Accel-compatible, so this is a config flag, not a redesign (§7.4 owns the directive list).

#### 2.5.1 Client identity — mandatory, not optional

Every §5.7 limit and every §5.5 `ip` column is keyed on the client address, and behind nginx
the direct peer is always loopback. Without an explicit client-identity contract the
per-IP bucket degenerates to **one aggregate bucket per surface** (the default 100/min then
caps the whole service, not one client) and every audit row records `127.0.0.1` — failing
both the §5.7 guarantee and #391's "audit … IP" criterion. The contract (amendment 1):

- The service trusts a forwarding header **only** when the TCP peer is inside
  `DOKUMENQ_TRUSTED_PROXY_CIDRS` (default `127.0.0.1/32,::1/128`); otherwise the peer address
  is the client address and any forwarding header is ignored.
- nginx must **overwrite** the header (`proxy_set_header X-Forwarded-For $remote_addr;`),
  never append with `$proxy_add_x_forwarded_for` — the leftmost element of an appended
  header is attacker-controlled.
- The resolved client address feeds both the rate limiter and the audit row. It is never
  trusted for authorization.
- Cloudflare stays **DNS-only** for this hostname (an invariant the vps repo already
  documents): an orange-cloud hop would replace `$remote_addr` with an edge IP and silently
  reintroduce the aggregate ceiling. If proxying is ever wanted, `real_ip_header
  CF-Connecting-IP` plus a trusted-CIDR list is a separate, reviewed change.
- Landed with issue #10: the service implements this contract (the `client_ip` trust
  policy resolves the §5.10 client address once per request for BOTH the §5.7 limiter and
  the §5.5 audit rows), and the vps vhost ships the `X-Forwarded-For $remote_addr`
  overwrite — the aggregate-ceiling behaviour is retired, not disclosed.

#### 2.5.2 Two listeners: public and admin

The in-process "private interface" check cannot distinguish an external request from a
local one once nginx is in front: nginx's own connection is loopback, so §5.8's interface
restriction is void and only the admin token remains. Amendment 1 makes the boundary
structural:

- **Public listener** (`DOKUMENQ_LISTEN_ADDR`, default `127.0.0.1:8080`, proxied by nginx):
  `/v1/authorize`, `/v1/documents*`, `/v1/o/*`, `/v1/healthz`, `/v1/readyz`.
- **Admin listener** (`DOKUMENQ_ADMIN_LISTEN_ADDR`, default `127.0.0.1:8081`, **never
  proxied**): `/v1/internal/admin/*`, `/v1/internal/cluster`, `/v1/internal/commit`,
  `/metrics`. Requests to admin paths on the public listener are a uniform 404.
- Defence in depth, not the boundary: the admin listener asserts a loopback bind at
  startup; the admin token stays required; nginx additionally answers `404` for
  `/v1/internal/`.

### 2.6 Browser transfer contract (Mode B)

Bytes move browser↔DokumenQ directly (§2.1 step 4), which crosses origins: the app lives on
its own hostname, DokumenQ on `dokumenq.ahaqqu.com`. A cross-origin `fetch`/XHR with `PUT`,
`Content-Type` or `Content-Disposition` triggers a preflight, so without an explicit origin
policy the "fast" path does not work at all in a browser. Amendment 1 fixes the contract:

- **Origin allowlist per app**: `app_credentials.allowed_origins` (JSON array, set at
  registration, admin-updatable). Empty = server-side (Mode A) only.
- **Byte endpoints** answer `OPTIONS` (preflight) *before* signature verification — a
  preflight carries no signed method — bounded by the per-IP bucket and writing no audit
  rows. Response: `Access-Control-Allow-Origin: <matched origin>` (echo, never `*` when an
  allowlist exists), `Vary: Origin`, `Access-Control-Allow-Methods: GET, PUT, HEAD,
  OPTIONS`, `Access-Control-Allow-Headers: content-type, content-disposition`,
  `Access-Control-Expose-Headers: content-disposition, content-length, etag,
  x-request-id`, `Access-Control-Max-Age: 600`. No `Access-Control-Allow-Credentials`:
  the signed URL *is* the credential and no cookie is ever sent.
- **Downloads that do not need CORS**: `<a download>` / top-level navigation are not
  CORS-gated, so `get` URLs work even when the app has no allowlist; only `fetch`-based
  preview needs the policy.
- **Range, HEAD and ETag**: a document service without these is not usable for PDF preview
  (Safari fetches PDFs with `Range` requests and behaves badly without `206`) or video seek.
  Byte GETs therefore support `Accept-Ranges: bytes`, a single `Range` → `206` +
  `Content-Range`, unsatisfiable → `416` + `Content-Range: bytes */<size>` (multi-range
  requests are answered with the full `200`), `HEAD` under a `get` signature, and a strong
  `ETag: "<sha256>"` with `If-None-Match` → `304` — free, because content addressing makes
  the digest the identity.
- **Response hygiene** on every byte response: `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: cross-origin` (CORS is the
  gate, not CORP), `Content-Security-Policy: default-src 'none'; sandbox`, and
  `Cache-Control: private, no-store` (already present). `disposition=inline` is only
  honoured for the sniffable allowlist (§5.3) — `text/html` and `image/svg+xml` are not on
  it, which keeps stored-XSS off the origin even when inline preview is enabled.
- **Upload contract**: the browser sends `PUT` to the signed URL; the server compares the
  body against the signed `z`/`t` and rejects a length or sniff mismatch with `415`.
  `Content-Disposition` on upload supplies only the filename (sanitized server-side);
  non-ASCII names are emitted on download with RFC 5987 `filename*` plus an ASCII fallback.


## 3. Storage layout

### 3.1 Content-addressed object store

- Object path: `{data_root}/data/<sha256[0:2]>/<sha256[2:4]>/<sha256>` — plain files, mode
  0600, owned by the unprivileged service user.
- Content addressing gives free integrity verification (the migration drill's checksum audit
  IS a sha256 walk), optional per-app dedupe, and immunity to filename/path attacks.
- The manifest maps `document_id → sha256`. A document is therefore movable: location is
  metadata, never implicit in the id or the path.

Deliberate deviation from the charter's `{app}/{bucket}/{yyyy}/{mm}/{ulid}` sketch: with a
content-addressed store, the app/collection/date dimensions live in the manifest (queryable)
instead of the filesystem. Same capabilities, rsync-friendly layout, dedupe becomes trivial.
Owner veto welcome — it is a one-line change at this stage.

### 3.2 Manifest (SQLite, separate from objects)

Amendment 1 adds a **role** column to the table below: the control plane (§4.1) owns the
authoritative metadata, data nodes own only the rows needed to serve the bytes they hold.
One binary, one schema file, role-gated tables.

| Table | Lives on | Columns (abridged) | Notes |
|---|---|---|---|
| `documents` | control | id, app_id, collection, owner_subject, subject_kind, filename, mime, size, sha256, home_node, format_version, created_at, deleted_at, purged_at, supersedes | authoritative; `format_version` keeps on-disk migration possible; soft delete via `deleted_at`; `purged_at` is set when bytes are gone so a retried GET fails deterministically; `supersedes` is the optional replacement chain (§6) |
| `objects` | control | sha256, home_node, size, created_at | PK `(sha256, home_node)` — **location is a property of the digest per node**. Per-node dedupe is structural; cross-node dedupe is a non-goal (§4.4). Replaces the original `object_refs`, which could not express location and merely duplicated `documents.sha256` |
| `local_docs` | data | doc_id, app_id, subject_tag, filename, mime, size, sha256, deleted_at | the subset of `documents` this node serves; populated by `/v1/internal/commit`, tombstoned by delete propagation; **never authoritative** and rebuildable from the control manifest |
| `app_credentials` | control | app_id, secret_hash, secret_prev_hash, secret_rotated_at, allowed_origins, authorize_cidrs, quota_bytes, quota_objects, max_upload_bytes, gc_grace_days, data_class, created_at, revoked_at | secrets only ever as hashes; `secret_prev_hash` gives rotation an overlap window; `allowed_origins` is the §2.6 CORS allowlist; `authorize_cidrs` is the optional server-side caller allowlist (A2); `gc_grace_days` overrides the default (0 for the vault); `data_class` (`general`/`identity`) drives the §5.4 gate |
| `quota_reservations` | control | doc_id, app_id, bytes, expires_at | reserve-at-mint, settle-at-commit (§2.3): closes the check-then-upload overshoot without holding a transaction across the upload |
| `signed_url_nonce` | control | jti, expires_at | single-use signed URLs (off in v1, §9 Q7); expired rows GC'd |
| `audit_log` | every node | id, ts, request_id, app_id, subject_tag, action, document_id, node, ip, result | append-only, enforced by triggers (§5.5); `request_id` correlates service rows with nginx and the response `X-Request-Id`; rows outlive documents (no FK) |
| `schema_migrations` | every node | version, applied_at | sqlx's `_sqlx_migrations` fills this role |

- SQLite in **WAL mode**; single writer, concurrent readers. Metadata ops are cheap — the
  bottleneck at this scale is disk I/O for bytes, not SQLite. Keep transactions short: the
  upload path must never hold a write transaction across a body stream.
- **Quota accounting is logical, not physical**: quota sums `documents.size` over live rows.
  Content addressing makes physical bytes smaller than logical bytes when digests repeat;
  that difference is the dedupe benefit and must not leak into the quota rule, or two apps
  uploading identical bytes would be charged differently from one.
- **`read_grants` is removed from v1** (amendment 1). It gives the service a second authz
  authority, contradicting "apps authorize, service serves": sharing is the app minting a
  URL for the grantee's subject, not the service re-deciding. If a future need appears that
  the app truly cannot express, it returns with an explicit enforcement point, 128-bit
  grantee tags, and a §9 decision — the current 64-bit tag is fine for correlation, too
  weak for authorization.
- **Why not Postgres in v1**: zero external dependencies (one binary + files), rsync-portable
  (the migration and backup story depends on it), sufficient for the query profile (point
  lookups by id/sha), and matches the one-person ops reality. **Upgrade path**: all manifest
  access goes through a small internal store interface; if a future need (heavy listing,
  multi-node metadata transactions) outgrows SQLite, that interface is reimplemented over
  Postgres and the migration runbook gains a "dump manifest → import" step. Objects and their
  layout do not change.

### 3.3 Crash consistency, orphans and GC

The design previously said nothing about ordering, which is exactly where a storage service
gets its worst bugs. Amendment 1 pins it:

- **Commit order is fixed**: temp file `fsync` → `rename` into the fanout path → fanout
  directory `fsync` → *then* the manifest transaction (documents + objects + audit + quota
  settlement, one transaction). A crash therefore leaves at worst an unreferenced object —
  benign and reclaimable — never a live row pointing at missing bytes.
- **Temp sweep at startup**: `{data_root}/data/tmp/*.part` older than 1 h are removed;
  abandoned uploads otherwise accumulate forever after crashes or client disconnects.
- **Orphan sweep** (daily): objects with no `documents`/`quota_reservations` reference and
  older than max(TTL) + 24 h are deleted, dry-run first. Never sweep an object younger than
  a live reservation — that is the upload-in-flight window.
- **Deletion order is the reverse of creation**: set `deleted_at` → after the grace window
  delete bytes → delete the `objects` row → set `documents.purged_at` (row kept as a
  tombstone so audit still joins). Bytes-before-metadata means a crash leaves a row whose
  objects are still present, which the next GC pass retries; the opposite order would leave
  a 500-forever document.
- **GC grace is per-app** (amendment 1): `DOKUMENQ_GC_GRACE_DAYS` (default 30) can be
  overridden to 0 for consumers that promise immediate deletion (RumaQ #388's vault
  contract says hard delete removes object *and* metadata). The tombstone/audit rule still
  applies, and the UI must present any non-zero grace as a trash window, not as "deleted".
- **Refcount is a query, not a counter**: an `objects` row may be deleted when no live
  `documents` row references `(sha256, home_node)`. A counter would drift after any crash;
  a query cannot.


## 4. Migration and multi-node scaling

### 4.1 Roles, registry and the control plane

**The core correction (amendment 1).** The original §4.1 was not implementable: it routed on
a consistent-hash ring while declaring the *per-node* manifest authoritative for location,
but a node cannot read another node's SQLite file — so it could neither discover `home_node`
for a read nor authenticate an app on a peer's behalf. Amendment 1 makes the roles explicit:

- **Control plane** (one node; it may also hold a shard): authoritative manifest,
  credentials, metadata audit, quota, GC scheduler and registry — and **all**
  `/v1/authorize` and `/v1/documents*` traffic. It mints signed URLs for every node using
  per-node derived keys (§5.12), so the app bearer token never crosses a node boundary and
  no peer redirect is needed.
- **Data nodes** (zero or more): bytes, a `local_docs` cache of the rows they serve, and a
  local append-only audit of byte operations. They accept signed URLs and the internal
  commit/delete/tombstone calls. They proxy nothing and trust nothing but the signature.
- Registry = config file (JSON) with `node_id`, `role` (`control` | `data`), `base_url` (the
  node's own public hostname), `weight`, `state`. Deployed via the vps repo; no discovery,
  no gossip — the owner edits a file.
- **New writes**: `doc_id` (app-supplied ULID/UUID — issue #23 OQ-3(i) — or
  minted at authorize time) → consistent-hash ring over the
  data nodes → target. The ring only decides *placement for new objects*; it is never
  consulted to find an existing one.
- **Reads**: `documents.home_node` is the source of truth; the control plane mints for that
  node. A data node asked for bytes it does not hold answers the uniform 404 — it never
  redirects to a peer, because ring-derived redirection would be wrong for every object that
  predates a rebalance.
- **Write completion**: the data node streams, verifies and publishes, then calls
  `POST /v1/internal/commit` on the control plane (private network, cluster token). The
  control plane commits documents + objects + audit + quota settlement in one transaction and
  returns the metadata; the data node caches the row in `local_docs` and answers `201`.
  If that response is lost, the retry's `409` carries the same metadata and the data node
  writes its `local_docs` row from it; `POST /v1/internal/index/rebuild` is the backstop.
  A failed commit returns `503`; the object is already durable, and the retry is safe because
  PUT is create-only.
- **Failure modes**: control plane down → no new mints, while already-minted URLs (≤ 300 s)
  keep serving bytes. Data node down → the control plane answers `503` for its documents
  (registry `state=maintenance`), never a redirect. Losing a data node loses one shard;
  losing the control plane is a backup-restore event (§5.6).
- Per-node hostnames (`n1.dokumenq.ahaqqu.com`, …) plus a wildcard certificate are an **M3
  prerequisite**, not a later nicety (§9 Q3): the URL host is part of the signed identity.
- The single-node MVP is the same binary with `role = control+data`; M1 → M3 is an evolution,
  not a fork.

### 4.2 Location is metadata

Because the physical path is derived from sha256 and `objects.home_node` records the node that
holds it: adding a node, changing weights, or moving a shard never rewrites content or
re-derives paths — it is (1) copy bytes, (2) verify, (3) flip the `objects` rows, (4) update
registry weights. Migration and rebalancing deliberately share all machinery.

Dedupe is **per node**: `objects` is keyed `(sha256, home_node)`, so the same digest can exist
on two nodes and is stored once on each. Cross-node dedupe would need one canonical owner for
a digest and a byte-fetch between nodes — replication by another name, and replication is a
non-goal (§4.4).

### 4.3 Migration runbook

Two distinct operations share this machinery. The M2 drill is **4.3.1**; **4.3.2** is the
cluster equivalent and is not exercised until M3.

#### 4.3.1 Whole-node move (the drilled path)

1. **Pre**: target provisioned (same layout, same service version); lower the DNS TTL to
   60 s at least one TTL period before cutover; registry on the source notes the window.
2. **Warm copy (while live)**: `rsync -a --delete` the data root. Objects are immutable and
   content-addressed, so repeated warm passes are safe and idempotent; the manifest is
   excluded from these passes.
3. **Freeze**: `/v1/authorize` refuses new writes (503) and in-flight uploads drain. Reads
   may continue; they are served by the source until cutover.
4. **Final delta and manifest**: one short rsync pass for the objects written since the last
   pass, then a WAL-safe `sqlite3 .backup` of the manifest to the target — never copy a live
   `.db`, `-wal` or `-shm`.
5. **Verify**: sha256 walk of every object against the manifest, row counts match, and
   `PRAGMA integrity_check` passes. Any mismatch aborts the cutover; the source is intact.
6. **Cutover**: start the target, point DNS/`base_url` at it, update the registry. The target
   is provisioned with the same `node_id` and signing key, and URLs live ≤ 300 s, so anything
   minted pre-cutover works until it expires.
7. **Post**: smoke test (signed GET + PUT), unfreeze writes, confirm audit continuity by
   `request_id`/timestamp, keep the source read-only for a retention period, then
   decommission it.

**Restore ordering is the same rule**: objects first, then the manifest. Reversing it creates
a manifest that references bytes the snapshot does not contain.

#### 4.3.2 Shard move in a cluster (M3)

The control plane stays put; only `objects` and `local_docs` for one shard move.

1. Add the target node to the registry with weight 0 (it receives no new writes).
2. Warm rsync the shard's objects (`objects.home_node == source`), verify digests.
3. Mark that shard `maintenance` in the registry: the control plane returns 503 for new
   writes placed there, while reads and other shards continue.
4. Delta copy, then flip the shard's `objects.home_node` rows in one transaction; the target
   rebuilds `local_docs` from the control manifest.
5. Verify, unfreeze, move weight to the target; keep the source copy for the retention window,
   then GC it.

The same runbook with a per-shard scope is the rebalance procedure — steps 2–4 run per shard,
and step 4 flips `home_node` only after verification.

### 4.4 What v1 explicitly does not solve

No cross-node dedupe, no replication or erasure coding, no online zero-downtime rebalancing
(freeze windows are acceptable at this scale), no peer-to-peer redirect, no multi-region, and
no automatic control-plane failover — a lost control plane is a restore from §5.6 backups.
The control plane is a metadata single point of failure; the byte plane is not. All of this is
additive later: the manifest already carries location; the registry already carries state.

## 5. Security invariants

1. **No unauthenticated byte access, ever.** No public URLs, no directory listing, no unauthed
   metadata. Every read/write of bytes goes through a verified signature or an app token.
   CORS (§2.6) is an origin policy layered on top of that, never a substitute for it.
2. **Signed URLs**: HMAC-SHA256 over the §2.4 canonical string, per-node signing key delivered
   by `LoadCredential` (§5.12), TTL ≤ 300 s, method-scoped (a PUT URL cannot GET and vice
   versa), app-scoped (signature app must match the document's app), node-scoped (wrong node
   rejects), `kid`-tagged for rotation. The descriptor fields (`size`, `mime`, optional
   `sha256`, `collection`) live inside the MAC, so authorize-time intent is **enforced** at
   completion rather than re-declared by the browser. Expired, tampered, malformed or
   unknown-`kid` → uniform 404 + audit row, fail closed. Single-use is optional and, when
   enabled, atomic (`INSERT … ON CONFLICT DO NOTHING`).
3. **Upload hardening** (mirrors RumaQ's pinned policy): size cap enforced on Content-Length
   *before* reading the body and again while streaming; the signed `size`/`mime` must match
   the body; magic-byte sniff vs declared mime — mismatch → **reject (415), never override**;
   filenames stripped to sanitized basenames; the declared-type allowlist excludes
   `text/html` and `image/svg+xml`, so inline preview cannot become stored XSS.
4. **At-rest protection — a provisioning gate for identity data, not a preference.**
   The v1 baseline remains: dedicated unprivileged user, mode 0600, full-disk encryption
   (LUKS), client-side-encrypted off-box backups. Amendment 1 closes the "LUKS *if the host
   supports it*" hole for the first consumer: RumaQ's vault holds KTP, KK, akta and paspor —
   identity documents — and RumaQ #388 required server-side encryption. Any app registered
   with `data_class = identity` is therefore refused unless the vps automation has verified
   LUKS (`cryptsetup status`) and written a dated attestation file that the service reads at
   startup (`DOKUMENQ_AT_REST_ATTESTATION_FILE`). No attestation → identity-class
   registration and byte operations answer 503 with a precise error. If a host cannot do
   LUKS, the choices are per-object envelope encryption for that collection (promoted from
   v2, accepting the dedupe loss) or not hosting that collection on that host. This still
   does **not** defend against a compromised running root; envelope encryption with the key
   held by the app (zero-knowledge mode) is the only design here that does, and it remains a
   v2 option with its own §9 decision.
5. **Audit log**: every operation — authorize mint, upload, byte GET/HEAD/PUT, delete, admin
   ops, and *failed* validations — with request_id, app, subject_tag, action, doc, node, IP,
   timestamp, result. **Append-only is enforced by construction**, not convention: SQLite
   `BEFORE UPDATE` / `BEFORE DELETE` triggers `RAISE(ABORT)` on `audit_log`, and CI greps for
   any code path that mutates it. `request_id` (ULID, also returned as `X-Request-Id`)
   correlates service rows with nginx. Retention ≥ 1 year: rows are **never purged in v1**
   (they are small); a monthly export to the off-box archive is a copy, not a delete. A
   purge, if ever required, is an explicit runbook that detaches a whole partition — never a
   row-level delete in the live table.
6. **Backups**: the manifest is snapshotted **hourly** with WAL-safe `sqlite3 .backup` (24 h
   of metadata loss is not acceptable for a document index even when the bytes are intact);
   objects and the manifest snapshot go off-box via restic, client-side encrypted, to R2,
   with an object-lock/immutability policy so a compromised host cannot delete history.
   Retention ~30 daily / 12 monthly. **Ordering is mandatory: objects first, then the
   manifest** — a restored manifest must never reference bytes its snapshot lacks. Targets:
   metadata RPO ≤ 1 h, bytes RPO ≤ 24 h, RTO ≤ 4 h. The restore runbook is **executed
   successfully once** before MVP sign-off, then quarterly.
7. **Rate limits**: `/v1/authorize` per-app token bucket (default 60/min) plus a per-IP bucket
   checked before authentication; byte endpoints per-IP before the signature gate; signed
   PUT per-subject (default 20/min, matching RumaQ's vault). Buckets are per surface (the
   §7.3 config owns the defaults) and bounded by an LRU cap. Per-IP keying resolves the
   §5.10 client address (trusted-proxy last hop, TCP-peer fallback — §2.5.1, implemented
   with issue #10), so behind nginx each client draws its own bucket instead of sharing
   one aggregate ceiling. Per-app **rate** overrides remain deferred to the quota slice.
8. **TLS mandatory**: real cert via vps-repo automation; no plaintext listener except
   loopback for the proxy. HSTS. The public and admin surfaces are **separate listeners**
   (§2.5.2): nginx proxies only the public one, so the "private interface" claim is enforced
   by the bind, not by a peer-address check that a proxy would defeat.
9. **Secrets discipline**: signing secrets, app credentials and cluster/admin tokens never
   enter any repo, chat or fixture. They exist as root-owned 0600 **source** files deployed
   by the vps automation; the service receives them via systemd `LoadCredential=`
   (`$CREDENTIALS_DIRECTORY`) — a non-root service cannot read root-owned 0600 files
   directly, and running as root to work around that is not acceptable. On startup the
   service asserts each secret path is a regular file, not group/world-accessible, and
   fails closed otherwise. Test fixtures are synthetic only.
10. **Client identity and proxy trust**: the client address is the TCP peer unless that peer
    is inside `DOKUMENQ_TRUSTED_PROXY_CIDRS`, in which case the proxy-overwritten header
    (`DOKUMENQ_CLIENT_IP_HEADER`) is used. It feeds rate limits and audit **only**, never
    authorization. Cloudflare proxy stays DNS-only for the byte hostname; a proxied hop
    would replace `$remote_addr` with an edge IP and silently reintroduce the aggregate
    ceiling. `X-Forwarded-For` is never trusted from an untrusted peer, and the leftmost
    element is never trusted at all.
11. **Signed-URL hygiene**: a signed URL is a live capability for its TTL. nginx must not log
    query strings for `/v1/o/` (`log_format` without `$args`/`$request` for that location);
    the service must never log a full URL or query string; the integration guide tells apps
    the same. Byte responses carry `Referrer-Policy: no-referrer`, `Cache-Control: private,
    no-store`, `X-Content-Type-Options: nosniff` and a sandbox CSP (§2.6). Browser history
    and shared screenshots are not defendable; the TTL is the mitigation, single-use is the
    switch for PUT if replay ever matters.
12. **Key management and rotation**: one signing key per node per epoch, delivered via
    `LoadCredential`; the URL and canonical string carry `kid`, and verification accepts the
    current and previous epoch for one TTL window so rotation is a restart, not an outage.
    In a cluster the control plane derives each node's key with HKDF-SHA256 from a master it
    alone holds (`info = dokumenq/signing/<node_id>/<epoch>`); a data node receives only its
    own derived key, so §9 Q2's per-node isolation is preserved while the peer redirect
    disappears. The subject-tag key is **separate** (`DOKUMENQ_SUBJECT_TAG_KEY_FILE`) and
    never rotates with signing keys, so audit correlation survives rotation; app secrets
    rotate with a `secret_prev_hash` overlap window and both rotations emit an audit row
    (`admin.key.rotated`, `admin.app.rotated`).

## 6. API sketch (v1)

**Conventions (amendment 1).** Errors are a typed envelope — `code` is stable contract,
`message` is human-only:

```json
{ "error": { "code": "document_exists", "message": "document already exists" } }
```

Every response carries `X-Request-Id` (ULID), and the audit row for the operation carries the
same value. Missing, foreign-app and soft-deleted documents all answer the same
`404 not_found`. All byte-moving endpoints are create-only: a retried PUT that lost its
response sees `409 document_exists` with the existing metadata, which the client reconciles
against its declared digest — never a silent overwrite.

### App-token endpoints (Authorization: Bearer <app secret>)

| Method & path | Purpose | Notes |
|---|---|---|
| `POST /v1/authorize` | Mint a short-TTL signed URL | Body: `method` (`get`/`put`), `doc_id` or upload descriptor (`size`, `mime`, `sha256?`, `collection?`), `subject`, `ttl?`, `single_use?` (400 in v1), `disposition?`. Returns `url`, `doc_id`, `expires_at`, `node`. Quota **reserved** here (§2.3); ring/manifest resolved here. |
| `PUT /v1/documents` | Server-side multipart upload | App-backend transfer (Mode A). Same hardening as signed PUT, including the signed descriptor checks applied to the request fields. |
| `GET /v1/documents/{id}` | Metadata | sha256, size, mime, timestamps, home_node, `supersedes?`. 404 across apps. |
| `GET /v1/documents` | List | Cursor pagination; filters: `collection`, `subject`, `since`, `prefix?`. Control-plane only — it is the one place the whole index exists. |
| `DELETE /v1/documents/{id}` | Soft delete | Sets `deleted_at`; bytes GC'd after the app's grace window (`DOKUMENQ_GC_GRACE_DAYS`, per-app override, 0 allowed); audit row in the same transaction; audit outlives the document. |
| `POST /v1/documents/{id}/restore` | Undo a soft delete | Only while the grace window is open; clears `deleted_at`; audited. Without this a trash window is not a feature, just a delay. |

Sharing is **not** an endpoint: the app mints a URL for the grantee's subject with its own
authorization rules. `read_grants` is removed from v1 (§3.2) so the service keeps exactly one
authz authority.

### Signed-URL endpoints (query-string signature, no bearer)

| Method & path | Purpose | Notes |
|---|---|---|
| `GET /v1/o/{doc_id}` | Stream bytes | Signature (§2.4), then local lookup, then audit. Supports `Range` (single range → `206`, unsatisfiable → `416`), `ETag` + `If-None-Match` (`304`), `Accept-Ranges: bytes`. Disposition honored; `Cache-Control: private, no-store`; `Referrer-Policy: no-referrer`. |
| `HEAD /v1/o/{doc_id}` | Headers only | Under a `get` signature; same validation and audit (`object.head`); no body. |
| `OPTIONS /v1/o/{doc_id}` | CORS preflight | Answered **before** signature verification (a preflight has no signed method), per-IP bounded, **no audit row**. Allowlist from `app_credentials.allowed_origins` (§2.6). |
| `PUT /v1/o/{doc_id}` | Receive bytes | Signed `size`/`mime` enforced; cap on Content-Length and while streaming; sniff on completion; publish then internal commit; audited. |

### Admin & ops endpoints (admin **listener**, §2.5.2 — never proxied; admin token)

| Method & path | Purpose | Notes |
|---|---|---|

| `POST /v1/internal/admin/apps` | Register app | Issues `app_id` + secret **once**; sets `allowed_origins`, `data_class`, quotas. The response is the only plaintext ever. |
| `GET /v1/internal/admin/apps` | List apps | Quotas, `data_class`, `allowed_origins`, revoked state. |
| `POST /v1/internal/admin/apps/{id}/rotate` | Rotate secret | New secret shown once; old hash moves to `secret_prev_hash` for an overlap window (24 h default); audited. |
| `POST /v1/internal/admin/apps/{id}/revoke` | Revoke app | `revoked_at`; outstanding signed URLs die within one TTL; audited. |
| `PATCH /v1/internal/admin/apps/{id}` | Quotas / origins / CIDRs / data class | The policy surface behind the premium lever (#384/#377). |
| `POST /v1/internal/commit` | Data → control write completion | Cluster token; data nodes only. Commits documents + objects + audit + quota settlement. |
| `POST /v1/internal/tombstone` | Control → data: propagate a delete | Cluster token; clears the data node's `local_docs` row; audited on the data node. |
| `POST /v1/internal/purge` | Control → data: reclaim bytes | Cluster token; deletes the object after the grace window; the control plane then drops the `objects` row and sets `purged_at`. |
| `POST /v1/internal/index/rebuild` | Control → data: rebuild `local_docs` | Cluster token; the backstop for a lost commit response or a restored data node. |
| `GET /v1/internal/cluster` | Registry/ring view | Nodes, roles, weights, states, ring placement for a sample key, per-node object counts, disk headroom. |
| `GET /v1/healthz` | Liveness | Process up. Never checks disk (a full disk must not restart-loop the service). Public listener, unauthenticated, rate-limit exempt. |
| `GET /v1/readyz` | Readiness | Manifest writable, data root reachable, disk below the watermark, `role` dependencies reachable (control plane for a data node). Public listener. |
| `GET /metrics` | Prometheus text | Admin listener only. Requests, bytes, uploads, 429s, latency, object_missing count, disk used/headroom, manifest and audit sizes. |
| `POST /v1/internal/admin/gc` | Trigger a GC sweep | Explicit, bounded, idempotent: hard-deletes soft-deleted documents past `DOKUMENQ_GC_GRACE_DAYS` (§9 Q6) and purges unreferenced objects (§3.2 refcounted GC); every step audited (§5.5). No in-process cadence — an operator (or cron outside the service) triggers it. |


Client module (~100 lines TS, shipped in this repo's `clients/` when implemented): token
storage (the app secret stays in the *app's* secret store), `authorize` call, URL handoff to
the browser, `409` reconciliation, error mapping. No registry caching and no ring awareness —
the app never sees topology; `/v1/authorize` is the only routing API.

## 7. Deployment

### 7.1 Process model

Single systemd unit per node (`dokumenq.service`), dedicated unprivileged `dokumenq` user,
graceful SIGTERM drain, and restart limits that page instead of spin (`Restart=on-failure`,
`RestartSec=5`, plus the explicit guardrail pair `StartLimitIntervalSec=60` + `StartLimitBurst=5`
in the `[Unit]` section: five failures inside 60 s put the unit in the failed state and monitoring
pages — without the explicit interval, the default 10 s window can never trip a burst of 5 at
5 s spacing (at most 2 starts fit in 10 s), so a crash loop would restart every 5 s forever, V33-C2).

The original hardening list was a floor; amendment 1 pins the unit:

```
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
UMask=0077
ReadWritePaths=/srv/dokumenq
MemoryMax=1G
LimitNOFILE=65536
```

Secrets arrive via `LoadCredential=` (root-owned 0600 source → service-readable copy under
`$CREDENTIALS_DIRECTORY`); the env file carries paths and non-secret values only (§5.9,
§5.12). Restart-safe by construction: state is on disk, nothing in RAM matters — a restart
drops the in-memory rate-limit buckets, which is acceptable and documented.

### 7.2 Disk layout

```
/srv/dokumenq/
├── data/
│   ├── <aa>/<bb>/<sha256>   # content-addressed objects, mode 0600
│   └── tmp/                 # in-flight .part uploads (same fs → rename publish; swept at startup)
├── manifest/
│   └── dokumenq.db          # SQLite (WAL): + -wal/-shm at runtime
└── config/                  # non-secret only: registry.json, dokumenq.env (names + values)
```

Secrets live **outside** the data root: they are not state, they must never be rsynced to a
migration target or captured by a restic snapshot into R2. The service reads them from
`$CREDENTIALS_DIRECTORY` (or the dev-mode paths in §7.3). Data nodes use the same layout; their
`dokumenq.db` holds only `local_docs` + `audit_log` (§3.2).

### 7.3 Configuration surface (names only — values never in any repo)

| Variable | Meaning |
|---|---|
| `DOKUMENQ_DATA_ROOT` | Data root (default `/srv/dokumenq`) — the single self-contained root |
| `DOKUMENQ_NODE_ID` | This node's registry id |
| `DOKUMENQ_ROLE` | `control`, `data`, or `control+data` (default; the M1 single node is both) |
| `DOKUMENQ_REGISTRY_PATH` | Path to `registry.json` |
| `DOKUMENQ_BASE_URL` | Public base URL used inside signed URLs; a per-node hostname in a cluster |
| `DOKUMENQ_LISTEN_ADDR` | Public listener, loopback for nginx (default `127.0.0.1:8080`) |
| `DOKUMENQ_ADMIN_LISTEN_ADDR` | Admin listener — internal/admin/metrics only, **never proxied** (default `127.0.0.1:8081`) |
| `DOKUMENQ_TRUSTED_PROXY_CIDRS` | CIDRs whose forwarding header is trusted (default loopback only, §5.10) |
| `DOKUMENQ_CLIENT_IP_HEADER` | Header carrying the client address, read only from a trusted peer (default `X-Forwarded-For`) |
| `DOKUMENQ_SIGNING_SECRET_FILE` | Current-epoch HMAC signing key file (LoadCredential) |
| `DOKUMENQ_SIGNING_KEY_PREVIOUS_FILE` | Previous-epoch key, accepted for one TTL window during rotation (optional) |
| `DOKUMENQ_SUBJECT_TAG_KEY_FILE` | Stable, purpose-separated subject-tag key; falls back to the signing key with a startup warning on single node |
| `DOKUMENQ_ADMIN_TOKEN_FILE` | Admin token file |
| `DOKUMENQ_CLUSTER_TOKEN_FILE` | Internal node-to-node token (cluster roles only) |
| `DOKUMENQ_CONTROL_PLANE_URL` | Data nodes only: control-plane admin URL for commit/tombstone |
| `DOKUMENQ_AT_REST_ATTESTATION_FILE` | vps-written LUKS attestation; required for `data_class=identity` (§5.4) |
| `DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT` | Default per-object cap — **10 MiB**, matching RumaQ's pinned vault policy; per-app override wins |
| `DOKUMENQ_MAX_UPLOAD_BYTES_CEILING` | Hard ceiling an app override may not exceed (default 100 MiB) |
| `DOKUMENQ_SIGNED_URL_TTL_MAX` | Cap on client-requested TTL (≤ 300 s) |
| `DOKUMENQ_GC_GRACE_DAYS` | Default soft-delete → hard-delete window (30); per-app override may be 0 |
| `DOKUMENQ_DISK_WATERMARK_PCT` | Uploads answer 503 and readiness flips above this used-% (default 90) |
| `DOKUMENQ_LOG_LEVEL` | Structured log verbosity |
| `DOKUMENQ_RATE_LIMIT_AUTHORIZE_APP_PER_MIN` | `/v1/authorize` per-app token-bucket rate (§5.7; default 60). Bucket burst capacity = the per-minute rate; refill is the rate spread over the minute |
| `DOKUMENQ_RATE_LIMIT_IP_PER_MIN` | Per-IP token-bucket rate, checked before authentication on `/v1/authorize`, `/v1/documents*`, and `/v1/o/*` (§5.7; default 100, mirroring RumaQ's per-IP API posture). Each surface carries its own bucket |
| `DOKUMENQ_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN` | Per-subject signed-PUT upload bucket (§5.7, matching RumaQ's vault; default 20) |
| `DOKUMENQ_RATE_LIMIT_BUCKETS_MAX` | LRU cap on tracked buckets — the memory guard so a key flood (IP/app/subject churn) cannot balloon the heap (default 16384) |

**Per-client keying (issue #10, landed)**: the per-IP buckets key on the §5.10 client
address — the forwarding header's last hop from a `DOKUMENQ_TRUSTED_PROXY_CIDRS` peer, the
TCP peer otherwise (§2.5.1) — so the default `DOKUMENQ_RATE_LIMIT_IP_PER_MIN` of 100/min is
a genuine per-client budget, not the service-wide ceiling the pre-#10 aggregate keying
made it. It deliberately stays 100/min until the quota slice (per-app rate overrides,
issue #10's deferred point 3) revisits fairness per app; an EMPTY
`DOKUMENQ_TRUSTED_PROXY_CIDRS` restores peer-only keying (trust nothing) if ever needed.

### 7.4 ahaqqu/vps integration

New top-level `dokumenq/` directory in the vps repo (it is **not** `rumaq/` — it is its own
service), mirroring the `rumaq/` shape: `manifest`, `systemd/` unit, `nginx/` vhost + cert
config, `deploy.conf`, `sudoers`, env-path reference. Idempotent apply, no manual box edits,
same review discipline as every other host change. The env file lives only on the box under
the vps-repo-managed path — never in DokumenQ or RumaQ.

**nginx is part of the security and performance contract**, not just TLS. The vhost must pin:

| Directive | Value / rule | Why |
|---|---|---|
| `client_max_body_size` | `DOKUMENQ_MAX_UPLOAD_BYTES_CEILING` + slack | the existing `1m` precedent would reject every real document |
| `proxy_request_buffering` | `off` | otherwise nginx writes every upload to its own temp file before the service sees it (double disk I/O, worse latency) |
| `proxy_buffering` | `off` for `/v1/o/` | otherwise downloads buffer to disk and the service's streaming is defeated |
| `proxy_http_version` | `1.1` | keep-alive + streaming semantics |
| `proxy_read_timeout` / `proxy_send_timeout` | `300s` | large uploads/downloads on mobile links |
| `proxy_set_header X-Forwarded-For` | `$remote_addr` (**overwrite**) | §5.10; never `$proxy_add_x_forwarded_for` |
| `log_format` for `/v1/o/` | no `$args` / no `$request` | a signed URL is a live capability; logging it leaks one (§5.11) |
| `location /v1/internal/` | `return 404` | defence in depth; the real boundary is the un-proxied admin listener (§2.5.2) |
| `proxy_cache` | `off` everywhere | signed URLs are per-request and `no-store`; a cache is a data-leak bug |
| `proxy_intercept_errors` | `off` | preserve the service's typed status/body |
| HSTS / TLS | `max-age=31536000`, TLS 1.2+ | §5.8 |
| `limit_req` (optional) | coarse per-IP edge guard | the service still enforces §5.7; this is only a cheap first line |

TLS automation: use the **full-443 template** shape (the `kajianq` precedent, cert paths
rendered by the applier) rather than the once-render + `certbot --nginx` shape — certbot edits
the live file in place, which makes re-apply non-idempotent and hides the config from review.
Renewal stays with the existing certbot automation. DNS: add `dokumenq` (and later
`*.dokumenq` for per-node hostnames) **DNS-only** in Cloudflare; `ops/doctor.sh`'s NXDOMAIN
check must be updated in the same PR so the record cannot silently rot.

### 7.5 Monitoring, alerts and capacity

Monitoring was M2-only in the original plan; a single-disk service on a host the vps repo
documents as **disk-scarce** cannot wait. M1 ships:

- `/metrics` on the admin listener (§6): request counts/latencies by surface, bytes in/out,
  upload success/reject reasons, 429s, `object_missing` count, disk used/headroom, manifest and
  audit DB sizes, backup age. Scraped over SSH/tailnet or a loopback-only scrape — never
  through the public vhost.
- Alerts on: disk > 80% (warn) / > 90% (page), any `object_missing`, upload 5xx rate, authorize
  p95, backup age > 26 h, TLS expiry < 14 days, and a readiness flap.
- Capacity rule of thumb: budget the vault corpus at 2× its current size before the disk is
  half full, with no local backup copies (off-box only). Dedupe is per node and modest for
  scanned documents — do not plan on it.
- The disk watermark (`DOKUMENQ_DISK_WATERMARK_PCT`) makes a full disk a clean 503 with an
  audit row, not a half-written object and a 500 storm.

## 8. MVP milestone plan

| Milestone | Contents | #391 acceptance criteria covered |
|---|---|---|
| **M1 — single-node MVP** | App registration + token auth (`allowed_origins`, `data_class`, quotas); `POST /v1/authorize` with signed `size`/`mime`; signed GET/HEAD/PUT byte path with Range + ETag + CORS preflight; `PUT/GET/DELETE/restore /v1/documents`; size cap + magic-byte reject; **quota reserve/settle (A7)**; audit with `request_id` + append-only triggers; **public/admin listener split**; `LoadCredential` secrets; hardened systemd unit; TLS via vps automation; **hourly manifest snapshot** + nightly objects to R2 + **restore runbook executed once**; `/metrics` + disk watermark + alerts; `API.md` + client module + integration guide; test app proves expired/tampered/unauth/foreign-app fail | Signed-URL flows from a test app; unauth fails; two apps isolated + quotas enforced; audit + TLS; restore drill; vps automation deploy; API + <1 h integration guide |
| **M2 — migration drill** | Warm-rsync `migrate` runbook + sha256/`fsck` command shipped as a documented procedure and executed on a real VPS→VPS move; scrub; audit archive to R2; `X-Accel-Redirect` for GETs; backup-age + object_missing alerts verified against a real failure; rebalance dry-run on the single node | Migration is a first-class documented operation; restart-safe under systemd |
| **M3 — cluster + RumaQ swap** | Roles + registry live (control + 2 data nodes); **per-node hostnames + wildcard TLS**; control plane mints for every node with HKDF-derived keys; `/v1/internal/commit` + tombstone/purge; `local_docs`; audit aggregation; shard-move runbook executed for real; RumaQ `StorageAdapter` → DokumenQ (Mode A then B) | Multi-VPS scaling; cross-app isolation holds at 2 nodes; vault runs on DokumenQ |

**Amendment 1 changes the shape of M1.** It adds quotas, the browser contract
(CORS/Range/ETag), the listener split, hourly backups and monitoring — all of which are either
#391 acceptance criteria or P0 security/deploy items. If that is too much for one milestone,
split it: **M1a** = auth, byte path, quotas, audit, deploy contract (server-side Mode A only);
**M1b** = browser transfer (CORS/Range/ETag) + client module + integration guide. Do not point
a browser at the byte path before M1b. The CI gate also gains dependency scanning
(`cargo audit` or `cargo deny`) in M1 — threat A10 in §10.

### RumaQ adapter swap (what PR #399's seam needs)

The seam is `put/get/delete` (`backend/src/lib/storage.ts`). The DokumenQ implementation maps
mechanically:

- **Mode A (mechanical swap, no route edits)**: a `DokumenQStorageAdapter` implementing
  `put/get/delete` over the app-token endpoints (`PUT /v1/documents`, metadata + signed fetch
  for `get`, `DELETE`). `get()` still returns a `ReadableStream` — the Worker still streams;
  byte path gains one VPS hop but zero route changes. This is the swap PR.
- **Mode B (realizes the #391 speed goal)**: small adapter extension, e.g.
  `resolveSignedUrl(key, {disposition})`, and RumaQ's viewer/download routes hand the browser
  the signed URL instead of streaming through the Worker. This is the follow-up that removes
  the proxy hop. **Amendment 1 makes Mode B contingent on §2.6**: without the per-app CORS
  allowlist and Range support, Mode B fails in browsers for exactly the PDF preview it exists
  to accelerate, so M1b must land first.
- **Note the rule change**: PR #399 pinned "no signed URLs" for the R2 era. With DokumenQ the
  invariant becomes "no *unauthenticated* byte path; signed URLs are the only direct path" —
  the adapter comment must be updated when Mode B lands. #388's pivot comment also named
  `signedUrl` in the seam, which #399 did not ship; the Mode B extension closes that gap.
- **Vault policy mapping**: the app is registered with `data_class = identity` (LUKS
  attestation gate, §5.4), `max_upload_bytes` = 10 MiB + slack (the #399 pin), and
  `gc_grace_days = 0` — #388 promises that hard delete removes object **and** metadata, so the
  vault cannot inherit the 30-day default (§3.3). Upload `409 document_exists` after a lost
  response must be reconciled by the adapter against the declared digest, not treated as an
  error.
- RumaQ needs two new secrets (DokumenQ app token, base URL) via existing Worker secret
  mechanics — no R2 binding change until cutover, then `DOCUMENTS` binding retires.

## 9. Open questions for the owner — RESOLVED (owner, 2026-11-04)

1. **Stack**: **Rust** (owner override of the Bun+Hono recommendation). Accepted
   trade-off: a third language in the ecosystem — in exchange, smallest footprint,
   memory safety, single static binary. The portability principle adapts: keep the
   HTTP/streaming layer thin so a Node/TS exit stays a port, not a rewrite.
2. **Signing keys**: **per-node secret** (design default stands) — the §2.4
   one-hop redirect on non-owner nodes is accepted. *Amendment 1 keeps the per-node key
   but replaces the redirect with control-plane minting (§9.1.1); the decision's substance
   — no shared cluster secret — stands.*
3. **Domain name**: **`dokumenq.ahaqqu.com`** (owner's domain; several apps already
   live on its subdomains — see ahaqqu/vps). TLS via vps-repo automation (§7.4);
   per-node subdomains later (`n1.dokumenq.ahaqqu.com…`). *Amendment 1 promotes the
   per-node hostnames to an M3 prerequisite (§2.4, §4.1).*
4. **At-rest encryption**: **accept the §5.4 baseline**; per-file envelope
   encryption stays documented-not-built (v2). *Amendment 1 adds a provisioning gate for
   `data_class=identity` apps without changing the baseline for general data (§9.1.4).*
5. **Backup target**: **Cloudflare R2** (already provisioned for RumaQ vault + D1
   backups); restic client-side encryption; the restore drill remains an MVP
   acceptance criterion (§5.6).
6. **Deletion semantics**: **30-day GC grace confirmed** (soft-deleted before
   bytes purged) — the "undo" window for user documents. *Amendment 1 adds a per-app
   override (the vault sets 0 to honour #388's hard-delete contract) — §9.1.9.*
7. **Single-use signed URLs**: **off for v1** (replay window = TTL ≤ 300 s, default
   120 s); `jti` single-use stays built-in, off by default, per-app switchable.
8. **AGENTS.md**: **yes — first follow-up PR after this design merges**; encode the
   §5.9 secrets-discipline rules before any code PR.

Decisions also recorded on PR #1 (comment, 2026-11-04).

### 9.1 Amendment 1 — decisions for owner sign-off (2026-11-04)

Amendment 1 closes the gaps found reviewing the merged design against the implementation and
the host reality. Each item below changes or sharpens a decision; they are listed separately so
any of them can be vetoed without unwinding the rest. If one is rejected, its section reverts
and this PR is amended before merge.

1. **Cluster model: control plane + data nodes (§4.1).** Replaces per-node manifests and the
   peer redirect with one authoritative control plane that mints for all nodes, using per-node
   keys derived by HKDF-SHA256. Keeps §9 Q2's per-node isolation (a data node holds only its
   own key) and removes the n² secret-sharing problem, the unreachable-`home_node` read, and
   the split-brain metadata copy. Cost: the control plane is a metadata SPOF.
2. **Signed-URL string is now the implemented one plus `kid`, `size`, `mime` (§2.4, §5.2).**
   The document had drifted from the code (`collection`, `sha256`, `disposition` were already
   signed). The descriptor is now *enforced*, not merely validated.
3. **`read_grants` removed from v1 (§3.2, §6).** One authz authority: the app. Sharing is the
   app minting a URL for the grantee's subject.
4. **At-rest gate for identity data (§5.4).** LUKS is verified and attested by the vps
   automation before a `data_class=identity` app can be registered; otherwise envelope
   encryption for that collection or no hosting. This tightens §9 Q4 without reversing it for
   general data.
5. **Admin and metrics move to a second loopback listener (§2.5.2, §6).** The in-process
   "private interface" check cannot survive nginx; the bind is the boundary now.
6. **Default upload cap 10 MiB with a 100 MiB ceiling (§7.3).** Aligns the default with RumaQ's
   pinned 10 MiB vault policy instead of the current 100 MiB implicit default.
7. **Audit append-only enforced by triggers; no purge in v1; hourly manifest snapshots (§5.5,
   §5.6).** Closes the "convention, not construction" gap and reduces metadata RPO from 24 h
   to 1 h.
8. **Create-only documents, `supersedes` reserved, explicit `restore` endpoint (§6).** Replacing
   content is a new document plus an app-side pointer; a lost PUT response is reconciled via
   `409` + existing metadata.
9. **Per-app GC grace, vault sets 0 (§3.3).** RumaQ #388 promises hard delete removes object
   *and* metadata; the vault cannot inherit the 30-day default.

**Accepted deferrals (no sign-off needed, recorded so they don't get lost):** resumable
uploads (tus), envelope encryption where LUKS is present, zero-knowledge mode, multi-region,
control-plane automatic failover, cross-node dedupe, `X-Accel-Redirect` until M2, per-app rate
overrides until the quota slice, and IPv6-rotation-resistant rate limiting.

## 10. Threat model

The design's security claims are only meaningful against a stated adversary. Assets, in order
of sensitivity: document bytes (identity documents for the vault), app credentials and signing
keys, the audit log, metadata, availability.

| # | Adversary | Defences | Residual |
|---|---|---|---|
| A1 | Holder of a stolen signed URL | TTL ≤ 300 s, `private, no-store`, `no-referrer`, method/app/node scoping, audit; single-use available for PUT | URL is a bearer capability; binding it to an IP would break mobile NAT. TTL is the control. |
| A2 | Leaked app token | Per-app scope, uniform 404 across apps, rotation with `secret_prev_hash`, revocation, authorize rate limits | A token is total authority over that app's corpus until revoked; optional authorize CIDR allowlist for server-side callers. |
| A3 | Malicious end user of an app | The app authorizes; the service enforces app scope, signed descriptor, caps, sniff; no cross-app read path | An app that authorizes badly cannot be saved by the service (by design). |
| A4 | Cross-app IDOR | Every metadata and byte query is app-scoped; missing/foreign/deleted are one uniform 404 | Tests must keep pinning the uniform response. |
| A5 | Compromised host root | LUKS does not help; audit + immutable off-box backups are the recovery | Out of scope for confidentiality; stated explicitly rather than implied. |
| A6 | Disk theft | LUKS (attested for identity data, §5.4), 0600 objects, unprivileged user | A host without LUKS must not hold identity data. |
| A7 | Backup interception / deletion | restic client-side encryption, R2 object lock, retention | Key custody for the restic repo is a root-owned file — same discipline as §5.9. |
| A8 | Log/analytics leakage | No query-string logging, `no-referrer`, subject tags instead of raw subjects | App-side logging is the app's responsibility; the integration guide must say so. |
| A9 | Quota abuse / DoS | Per-app caps, quota reservations, per-surface buckets + LRU, disk watermark, uniform 413 | Per-IP limits are weak against IPv6 rotation; the app token is the real identity. |
| A10 | Supply chain | Minimal dependency set, `cargo fmt`/`clippy`/`test` in CI | `cargo audit`/`cargo deny` are **not** in CI yet — add in M1. |
| A11 | SSRF / path traversal | No user-controlled outbound URL (only the fixed control-plane URL); object paths derived from a validated 64-hex digest, never from filenames | — |

## 11. Service levels and acceptance

Goals without numbers are aspirations. These are the targets the milestones are judged
against; they are modest on purpose for a single-node, single-disk service.

| Dimension | Target |
|---|---|
| Availability | 99.5% per month, planned maintenance excluded |
| `POST /v1/authorize` | p95 ≤ 150 ms, p99 ≤ 500 ms at the §5.7 rates |
| Signed GET | TTFB p95 ≤ 300 ms for 1 MiB on the public link (network-bound); loopback throughput disk-bound |
| Signed PUT | p95 ≤ 1.25× the raw transfer time; zero full-body buffering in service or proxy |
| Error rate | 5xx < 0.5% of requests (client 4xx excluded) |
| RPO / RTO | metadata ≤ 1 h / bytes ≤ 24 h / RTO ≤ 4 h (§5.6) |
| Restore drill | executed once before MVP sign-off, then quarterly |
| Object limits | 10 MiB default, 100 MiB ceiling per app (§7.3) |
| Security acceptance | zero unauthenticated byte reads, zero cross-app reads in the test suite, 100% of mutating operations audited (asserted in tests) |

## Appendix — References

- Charter: ahaqqu/RumaQ#391 (incl. owner comment 2026-11-03: migration + multi-VPS requirements)
- First consumer: ahaqqu/RumaQ#388, MVP implementation PR ahaqqu/RumaQ#399 (`StorageAdapter`)
- Host config: ahaqqu/vps (top-level service dirs; `rumaq/` as the shape precedent)
- Quota lever context: ahaqqu/RumaQ#384, #377
- Amendment 1 review inputs: RumaQ#391 (charter + owner comment 2026-11-03), #388 (vault
  policy: 10 MiB cap, hard delete, identity documents), #399 (`StorageAdapter` seam, pinned
  415/no-signed-URL policy), ahaqqu/vps (DNS-only Cloudflare, certbot applier constraint,
  disk-scarce host), issue #10 (real client-IP propagation).

### Revision log

| Rev | Date | Change |
|---|---|---|
| 0 | 2026-11-03 | Initial design (PR #1) |
| 1 | 2026-11-04 | Review amendment: §2.4 signed descriptor + `kid`; §2.5 client identity, listeners, nginx contract; §2.6 browser transfer (CORS/Range/ETag); §3.2 roles, quota reservations, audit triggers, grants removed; §3.3 crash consistency + GC; §4 control plane; §5.4/5.5/5.6/5.9 hardening; §5.10–5.12; §6 API + error/retry semantics; §7.1–7.5 deployment and monitoring; §8 milestone deltas; §9.1 decisions; §10 threat model; §11 service levels |
| 2 | 2026-11-07 | OQ-3(i) (issue #23): §4.1 `doc_id` is app-supplied or minted; the create-only §6 `409 document_exists` now carries the existing object's `{doc_id, size, sha256, mime}` payload (same app only — no cross-app oracle); §2.3 quota gains the own-key rules at authorize (existing keys reserve nothing, stale own leases renew) |
