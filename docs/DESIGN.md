# DokumenQ — Architecture Design

| | |
|---|---|
| Status | Draft — for owner review |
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
- Optional `collection` label (opaque string, e.g. `vault`) lets an app partition its objects
  without DokumenQ interpreting them.

### 2.4 Signed-URL flow

1. App backend: `POST /v1/authorize` with its bearer token, body: intent
   (`get` existing doc id, or `put` upload descriptor: size, mime, optional sha256),
   `subject`, `ttl` (capped), optional `disposition`.
2. DokumenQ: verify token → quota → locate the object (manifest for existing, consistent-hash
   ring for new) → mint.
3. Signed URL: `https://<node>/v1/o/<doc_id>?m=get|put&e=<unix>&a=<app>&u=<subject_tag>&mac=<b64url>`.
   `mac = HMAC-SHA256(node_signing_secret, canonical string of node|doc_id|method|expiry|app|subject_tag[|jti])`.
   `subject_tag` is a truncated HMAC of the subject so audit can correlate without putting
   raw user identifiers into URLs/logs. TTL ≤ 300 s (default 120 s). Single-use is optional
   per app: a `jti` recorded in a nonce table, checked then discarded.
4. Browser transfers bytes directly. DokumenQ verifies, serves/receives, streams (no full
   buffering), audits.

Node targeting: a signature is only valid on the node named in the canonical string. A URL
minted for node Y is rejected by node X. When `/v1/authorize` is called on a non-owner node,
it returns the owner's `/authorize` URL (one redirect hop); the client module hides this.

### 2.5 Reverse proxy — recommendation: nginx

**Recommendation: nginx**, not Caddy. The vps repo already automates nginx vhosts + certs for
existing services; a second proxy stack on the box means a second automation path for zero
gain. Byte path v1: nginx terminates TLS and proxies to the service, which streams from disk.
If throughput ever demands it, GET responses can switch to `X-Accel-Redirect` (service still
validates the signature, nginx serves the file) — the fanout layout below is already
X-Accel-compatible, so this is a config flag, not a redesign.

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

| Table | Columns (abridged) | Notes |
|---|---|---|
| `documents` | id, app_id, collection, owner_subject, filename, mime, size, sha256, home_node, format_version, created_at, deleted_at | `home_node` is the location-as-metadata column; `format_version` keeps future on-disk migrations possible; soft delete via `deleted_at` |
| `object_refs` | app_id, sha256, document_id | enables optional per-app dedupe + refcounted GC |
| `app_credentials` | app_id, secret_hash, quota_bytes, quota_objects, max_upload_bytes, created_at, revoked_at | secret never stored plaintext |
| `read_grants` | document_id, grantee_subject_tag, permission, expires_at | optional ACL rows the app writes; enforcement point for shared access later |
| `signed_url_nonce` | jti, expires_at | single-use signed URLs (optional); expired rows GC'd |
| `audit_log` | id, ts, app_id, subject_tag, action, document_id, node, ip, result | append-only; rows outlive documents (no FK) |
| `schema_migrations` | version, applied_at | manifest schema evolves via ordered migrations |

- SQLite in **WAL mode**; single writer, concurrent readers. Metadata ops are cheap — the
  bottleneck at this scale is disk I/O for bytes, not SQLite.
- **Why not Postgres in v1**: zero external dependencies (one binary + files), rsync-portable
  (the migration and backup story depends on it), sufficient for the query profile (point
  lookups by id/sha), and matches the one-person ops reality. **Upgrade path**: all manifest
  access goes through a small internal store interface; if a future need (heavy listing,
  multi-node metadata transactions) outgrows SQLite, that interface is reimplemented over
  Postgres and the migration runbook gains a "dump manifest → import" step. Objects and their
  layout do not change.

## 4. Migration and multi-node scaling

### 4.1 Node registry and consistent hashing (v1: static)

- Registry = config file (JSON) listing nodes: `node_id`, `base_url`, `weight`, `state`.
  Deployed via the vps repo; no discovery protocol, no gossip — the owner edits a file.
- **New writes**: `doc_id` (ULID, minted at authorize time) → consistent-hash ring over the
  registry → owning node. The ring makes weight changes move a minimal fraction of keys.
- **Reads**: the manifest's `home_node` is the source of truth for where bytes live. The ring
  is only consulted for objects with no manifest row yet (new uploads). A node asked for an
  object it does not hold responds with the owner's identity — it never proxies bytes v1.

### 4.2 Location is metadata

Because the physical path is derived from sha256 and the manifest records `home_node`:
adding a node, changing weights, or moving a shard never rewrites content or re-derives paths —
it is (1) copy bytes, (2) verify, (3) flip `home_node`, (4) update registry. The two features
(migration, rebalancing) deliberately share all machinery.

### 4.3 Migration runbook (node → node; the drilled path)

1. **Pre**: target node provisioned (same layout, same service version); registry on the
   source notes the maintenance window.
2. **Freeze**: stop writes — maintenance mode makes `/v1/authorize` return 503 (reads may
   continue; they will fail over to the target in step 5).
3. **Copy**: stop the service; `rsync -a` the entire data root to the target.
4. **Verify**: run the sha256 audit command — walk every object, recompute the hash, compare
   to the manifest. Any mismatch aborts the cutover (source is still intact).
5. **Cutover**: point DNS/base_url at the target; start the service; registry now lists the
   target (same node_id or updated record).
6. **Post**: smoke test (signed GET + PUT), unfreeze writes, and confirm the audit log picked
   up where it left off. Source kept read-only for a retention period, then decommissioned.

The same runbook with per-shard scoping (subset of `home_node` values) is the rebalance
procedure — step 3–4 run per shard, step 5 flips `home_node` rows batch-wise after verification.

### 4.4 What v1 explicitly does not solve

No automated cross-node request routing beyond the owner-redirect, no online zero-downtime
rebalancing (freeze windows are acceptable at this scale), no replication. All three are
additive later: the manifest already carries location; the registry already carries state.

## 5. Security invariants

1. **No unauthenticated byte access, ever.** No public URLs, no directory listing, no unauthed
   metadata. Every read/write of bytes goes through a verified signature or an app token.
2. **Signed URLs**: HMAC-SHA256, per-node signing secret (file-based, 0600), TTL ≤ 300 s,
   method-scoped (a PUT URL cannot GET and vice versa), app-scoped (signature app must match
   the document's app), node-scoped (wrong node rejects). Expired/tampered → fail closed +
   audited. Single-use optional.
3. **Upload hardening** (mirrors RumaQ's pinned policy): size cap enforced on Content-Length
   *before* reading the body and again while streaming; magic-byte sniff vs declared mime —
   mismatch → **reject (415), never override**; filenames stripped to sanitized basenames.
4. **At-rest protection (honest gap, design decision required)**: R2 had server-side encryption.
   On the VPS the v1 baseline is: dedicated unprivileged user, file mode 0600, full-disk
   encryption (LUKS) if the host supports it, encrypted off-box backups (restic encrypts
   client-side). This defends against disk theft and backup interception, **not** against a
   compromised running root. Per-file envelope encryption is the v2 option (documented, not
   built); it costs key management and breaks content-addressed dedupe for marginal threat
   coverage at this scale.
5. **Audit log**: every operation — authorize mint, upload, byte GET/PUT, delete, admin ops,
   and *failed* validations (tampered/expired signatures) — with app, subject_tag, action,
   doc, node, IP, timestamp, result. Append-only; retained ≥ 1 year (owner-configurable).
6. **Backups**: nightly `sqlite3 .backup` (WAL-safe snapshot of the manifest) + rsync/restic
   of objects + manifest to an off-box target, client-side encrypted, retention ~30 daily /
   12 monthly. Restore runbook must be **executed once successfully** before MVP is done.
   Backups are an acceptance criterion, not an afterthought.
7. **Rate limits**: `/v1/authorize` per-app token bucket (default 60/min) + per-IP global;
   byte endpoints per-IP; per-subject upload limit (20/min, matching RumaQ's vault). Limits
   are config, per-app overrides possible.
8. **TLS mandatory**: real cert via vps-repo automation; no plaintext listener except
   loopback for the proxy. HSTS. Admin/internal endpoints additionally restricted to private
   interfaces.
9. **Secrets discipline**: signing secrets and app credentials never enter any repo. They
   exist only as root-owned files (0600) deployed via the vps-repo automation; the service
   reads them from its config dir. Test fixtures are synthetic only.

## 6. API sketch (v1)

### App-token endpoints (Authorization: Bearer <app secret>)

| Method & path | Purpose | Notes |
|---|---|---|
| `POST /v1/authorize` | Mint a short-TTL signed URL | Body: `method` (get/put), `doc_id` or upload descriptor (`size`, `mime`, `sha256?`, `collection?`), `subject`, `ttl?`, `single_use?`, `disposition?`. Returns `url`, `doc_id`, `expires_at`, `node`. Quota + ring/manifest resolved here. |
| `PUT /v1/documents` | Server-side multipart upload | For app-backend transfers (adapter path). Same hardening as the signed-PUT path. Returns document metadata. |
| `GET /v1/documents/{id}` | Metadata | sha256, size, mime, timestamps, home_node. 404 across apps. |
| `GET /v1/documents` | List | Cursor pagination; filters: `collection`, `subject`, `since`, `prefix?`. |
| `DELETE /v1/documents/{id}` | Soft delete | Sets `deleted_at`; object GC'd after retention window; audit row written in the same transaction; audit outlives the document. |
| `PUT /v1/documents/{id}/grants` | Write ACL rows | Optional; app-defined grantee subject tags + permission + expiry. Powers future sharing without new authz logic in DokumenQ. |

### Signed-URL endpoints (query-string signature, no bearer)

| Method & path | Purpose | Notes |
|---|---|---|
| `GET /v1/o/{doc_id}?m=get&e=…&a=…&u=…&mac=…` | Stream bytes | Disposition honored (inline vs attachment); `Cache-Control: private, no-store`; audited. |
| `PUT /v1/o/{doc_id}?m=put&e=…&a=…&u=…&mac=…` | Receive bytes | Size cap + sniff on completion; manifest row created; audited. |

### Admin & ops endpoints (admin token, private interface)

| Method & path | Purpose | Notes |
|---|---|---|
| `POST /v1/internal/admin/apps` | Register app | Issues `app_id` + secret **once**; response is the only plaintext ever. |
| `POST /v1/internal/admin/gc` | Trigger a GC sweep | Explicit, bounded, idempotent: hard-deletes soft-deleted documents past `DOKUMENQ_GC_GRACE_DAYS` (§9 Q6) and purges unreferenced objects (§3.2 refcounted GC); every step audited (§5.5). No in-process cadence — an operator (or cron outside the service) triggers it. |
| `GET /v1/internal/cluster` | Registry/ring view | Nodes, weights, states, ring placement for a sample key, per-node object counts. |
| `GET /v1/healthz` | Liveness/readiness | Liveness: process up. Readiness: manifest writable + data root reachable. Unauthenticated but loopback/proxy-restricted. |

Client module (~100 lines TS, shipped in this repo's `clients/` when implemented): token
storage (app secret stays in the *app's* secret store), `authorize` call, URL handoff to the
browser, error mapping, optional registry caching. Nothing else — apps never touch the ring
or the manifest.

## 7. Deployment

### 7.1 Process model

Single systemd unit per node (`dokumenq.service`), `Restart=on-failure`, hardening
(`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/srv/dokumenq`, dedicated
`dokumenq` user). Secrets passed via root-owned files in the config dir (systemd
`LoadCredential`-compatible). Restart-safe by construction: state is on disk, nothing in RAM
matters.

### 7.2 Disk layout

```
/srv/dokumenq/
├── data/                 # content-addressed objects: <aa>/<bb>/<sha256>
├── manifest/
│   └── dokumenq.db       # SQLite (WAL): + -wal/-shm at runtime
└── config/
    ├── registry.json     # node registry (no secrets)
    ├── dokumenq.env      # env names + non-secret values only
    └── secrets/          # 0600 root-owned: signing key, admin token
```

### 7.3 Configuration surface (names only — values never in any repo)

| Variable | Meaning |
|---|---|
| `DOKUMENQ_DATA_ROOT` | Data root (default `/srv/dokumenq`) — the single self-contained root |
| `DOKUMENQ_NODE_ID` | This node's registry id |
| `DOKUMENQ_REGISTRY_PATH` | Path to `registry.json` |
| `DOKUMENQ_SIGNING_SECRET_FILE` | Per-node HMAC signing key file |
| `DOKUMENQ_ADMIN_TOKEN_FILE` | Admin token file |
| `DOKUMENQ_BASE_URL` | Public base URL used inside signed URLs |
| `DOKUMENQ_LISTEN_ADDR` | Loopback listener for the reverse proxy |
| `DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT` | Default per-object cap (per-app override in credentials) |
| `DOKUMENQ_SIGNED_URL_TTL_MAX` | Cap on client-requested TTL (≤ 300 s) |
| `DOKUMENQ_GC_GRACE_DAYS` | Soft-delete → hard-delete window |
| `DOKUMENQ_LOG_LEVEL` | Structured log verbosity |
| `DOKUMENQ_RATE_LIMIT_AUTHORIZE_APP_PER_MIN` | `/v1/authorize` per-app token-bucket rate (§5.7; default 60). Bucket burst capacity = the per-minute rate; refill is the rate spread over the minute |
| `DOKUMENQ_RATE_LIMIT_IP_PER_MIN` | Per-IP token-bucket rate, checked before authentication on `/v1/authorize`, `/v1/documents*`, and `/v1/o/*` (§5.7; default 100, mirroring RumaQ's per-IP API posture). Each surface carries its own bucket |
| `DOKUMENQ_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN` | Per-subject signed-PUT upload bucket (§5.7, matching RumaQ's vault; default 20) |
| `DOKUMENQ_RATE_LIMIT_BUCKETS_MAX` | LRU cap on tracked buckets — the memory guard so a key flood (IP/app/subject churn) cannot balloon the heap (default 16384) |

### 7.4 ahaqqu/vps integration

New top-level `dokumenq/` directory in the vps repo (it is **not** `rumaq/` — it is its own
service), mirroring the `rumaq/` shape: `manifest`, `systemd/` unit, nginx vhost + cert config,
`deploy.conf`, `sudoers`, env-path reference. Idempotent apply, no manual box edits, same
review discipline as every other host change. The env file lives only on the box under the
vps-repo-managed path — never in DokumenQ or RumaQ.

## 8. MVP milestone plan

| Milestone | Contents | #391 acceptance criteria covered |
|---|---|---|
| **M1 — single-node MVP** | App registration + token auth; `POST /v1/authorize`; signed GET/PUT byte path; `PUT/GET/DELETE /v1/documents`; size cap + magic-byte reject; audit log; TLS via vps automation; systemd unit; nightly backups + **restore runbook executed once**; `API.md` + integration guide; test app proves expired/tampered/unauth fail | Signed-URL flows from a test app; unauth fails; two apps isolated + quotas enforced; audit + TLS; restore drill; vps automation deploy; API + <1 h integration guide |
| **M2 — migration drill** | `migrate` runbook + sha256 audit command shipped as documented procedure; execute a real VPS→VPS move; rebalance tooling dry-run on single node; monitoring/alerting on disk + audit anomalies | Migration is a first-class documented operation; restart-safe under systemd |
| **M3 — multi-node + RumaQ swap** | Static registry + consistent-hash ring live (2 nodes); node-targeted authorize; shard-move runbook executed for real; RumaQ `StorageAdapter` → DokumenQ implementation behind PR #399's seam; direct-browser Mode B below | Multi-VPS scaling; cross-app isolation holds at 2 nodes; vault runs on DokumenQ |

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
  the proxy hop.
- **Note the rule change**: PR #399 pinned "no signed URLs" for the R2 era. With DokumenQ the
  invariant becomes "no *unauthenticated* byte path; signed URLs are the only direct path" —
  the adapter comment must be updated when Mode B lands.
- RumaQ needs two new secrets (DokumenQ app token, base URL) via existing Worker secret
  mechanics — no R2 binding change until cutover, then `DOCUMENTS` binding retires.

## 9. Open questions for the owner — RESOLVED (owner, 2026-11-04)

1. **Stack**: **Rust** (owner override of the Bun+Hono recommendation). Accepted
   trade-off: a third language in the ecosystem — in exchange, smallest footprint,
   memory safety, single static binary. The portability principle adapts: keep the
   HTTP/streaming layer thin so a Node/TS exit stays a port, not a rewrite.
2. **Signing keys**: **per-node secret** (design default stands) — the §2.4
   one-hop redirect on non-owner nodes is accepted.
3. **Domain name**: **`dokumenq.ahaqqu.com`** (owner's domain; several apps already
   live on its subdomains — see ahaqqu/vps). TLS via vps-repo automation (§7.4);
   per-node subdomains later (`n1.dokumenq.ahaqqu.com…`).
4. **At-rest encryption**: **accept the §5.4 baseline**; per-file envelope
   encryption stays documented-not-built (v2).
5. **Backup target**: **Cloudflare R2** (already provisioned for RumaQ vault + D1
   backups); restic client-side encryption; the restore drill remains an MVP
   acceptance criterion (§5.6).
6. **Deletion semantics**: **30-day GC grace confirmed** (soft-deleted before
   bytes purged) — the "undo" window for user documents.
7. **Single-use signed URLs**: **off for v1** (replay window = TTL ≤ 300 s, default
   120 s); `jti` single-use stays built-in, off by default, per-app switchable.
8. **AGENTS.md**: **yes — first follow-up PR after this design merges**; encode the
   §5.9 secrets-discipline rules before any code PR.

Decisions also recorded on PR #1 (comment, 2026-11-04).

## Appendix — References

- Charter: ahaqqu/RumaQ#391 (incl. owner comment 2026-11-03: migration + multi-VPS requirements)
- First consumer: ahaqqu/RumaQ#388, MVP implementation PR ahaqqu/RumaQ#399 (`StorageAdapter`)
- Host config: ahaqqu/vps (top-level service dirs; `rumaq/` as the shape precedent)
- Quota lever context: ahaqqu/RumaQ#384, #377
