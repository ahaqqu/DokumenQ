//! Shared types for the offline sync engine (docs/OFFLINE-SYNC.md §2–§4).
//!
//! The engine is mechanical transport: apps authorize, the service serves
//! (§2). Every credential-bearing capability enters through the injected
//! `Authorizer` and lives in a local variable for exactly one request — none
//! of these types ever carry a token, a pre-signed URL, or a header value.

/** §4 — persisted queue item. The record stored by `QueueStorage`. */
export interface QueueItem {
  /** §4 — engine-generated UUID v4; opaque queue identity. The host never supplies it. */
  id: string;
  /**
   * §2.1/§4 — the DokumenQ doc_id the signed URL targets, from
   * `authorize()`'s response. NEVER assumed to equal `id` (§5.1 OQ-3(i)).
   * Null until the first authorize succeeded.
   */
  serverDocId: string | null;
  /**
   * §7.2/§4 (OQ-2) — opaque host identity captured at enqueue. Never
   * interpreted by the engine; passed to `Authorizer.authorize` so the host
   * can fail closed on a subject mismatch.
   */
  ownerKey: string;
  /** §4 — host-opaque string ('document', 'receipt', …). */
  kind: string;
  /** §4 — the file bytes (IndexedDB Blob). Null once pruned or when never stored (oversize). */
  blob: Blob | null;
  /** §4 — normalized, allowlisted mime declared at authorize (server §5.3 allowlist, API.md §9.7). */
  mime: string;
  /** §4 — optional ASCII-sanitized display name for Content-Disposition (§12). */
  filename: string | null;
  /** §4 — digest computed at enqueue (WebCrypto); re-verified once before the first attempt (§6). */
  sha256: string | null;
  /** §4 — blob.size, kept after the blob is pruned. */
  bytes: number;
  /** §4 — host-opaque JSON; the HOST creates its metadata record, the engine never interprets it. */
  metadata: unknown;
  /** §5.2 — lifecycle state. `discarded` never persists (record + blob are deleted). */
  state: ItemState;
  /** §4/§5.3 — last failure, when the item is failed. */
  failure: QueueFailure | null;
  /** §4 — retry bookkeeping. */
  attempts: number;
  /** §4/§5.5 — earliest unix-ms the item may start its next attempt. 0 = immediately eligible. */
  nextAttemptAt: number;
  /** §4 — timestamps (host displays). */
  createdAt: number;
  /** §4/§5.2 — bytes-in time; set exactly when the bytes are safely in DokumenQ. */
  committedAt: number | null;
  /** §4/§5.2 — host-acknowledged time (`onCommitted` resolved). */
  syncedAt: number | null;
  /** §9 — integer schema/protocol version stamped on every item. */
  protocolVersion: number;
}

/** §5.2 state machine — the persisted states. */
export type ItemState =
  | 'queued'
  | 'preparing'
  | 'uploading'
  | 'uploaded'
  | 'done'
  | 'failed';

/** §4/§5.3 — `failure = { class, code, message, retryAfter? }`. */
export interface QueueFailure {
  class: FailureClass;
  code: FailureCode;
  /**
   * Human-only text (API.md §7: message is human-only). Never contains URLs,
   * query strings, metadata, or file contents (§10).
   */
  message: string;
  /** §5.3 — server Retry-After (seconds) for `rate_limited`; honoured over the backoff curve. */
  retryAfter?: number;
}

export type FailureClass = 'retryable' | 'permanent' | 'blocked';

/**
 * Closed failure-code taxonomy. Codes prefixed with a server status row come
 * from OFFLINE-SYNC.md §5.3; the rest are engine-side classifications
 * documented next to the producing code path.
 *
 * - retryable: `network` (fetch throws / opaque response / post-refresh 404),
 *   `server` (5xx, unparseable success), `rate-limited` (429 + Retry-After),
 *   `commit-failed` (host `onCommitted` rejected/timed out, §5.2).
 * - permanent: `oversize` (§5.6, at enqueue), `schema` (§5.2, at preparing),
 *   `blob-missing` (§8, evicted/corrupt/zero-length), `sha256-mismatch`
 *   (§5.3 201-digest differs — never re-upload), `conflict` (§5.3 409 digest
 *   differs or bare cross-app 409 — never overwritten), `bad-request` (400),
 *   `unsupported-media-type` (415), `origin-mismatch` (URL origin ≠ baseUrl).
 * - blocked: `identity` (§7.2 host fail-closed), `quota` (§5.6 aggregate),
 *   `retry-exhausted` (§5.5 cap), `reconcile-required` (§5.1 option (ii) /
 *   docId changed between attempts), `unsupported-version` (§9).
 */
export type FailureCode =
  | 'network'
  | 'server'
  | 'rate-limited'
  | 'commit-failed'
  | 'oversize'
  | 'schema'
  | 'blob-missing'
  | 'sha256-mismatch'
  | 'conflict'
  | 'bad-request'
  | 'unsupported-media-type'
  | 'origin-mismatch'
  | 'identity'
  | 'quota'
  | 'retry-exhausted'
  | 'reconcile-required'
  | 'unsupported-version';

/** Host display view of an item — the blob is never handed back out (memory hygiene; §4 keeps `bytes`). */
export type QueueItemView = Omit<QueueItem, 'blob'> & { hasBlob: boolean };

/** §2.1 — the closed Authorizer contract. The host implements this; the engine never calls `POST /v1/authorize` itself. */
export interface Authorizer {
  authorize(op: AuthorizeOp): Promise<{ url: string; docId: string }>;
}

export interface AuthorizeOp {
  method: 'PUT';
  /** Option (i) only: the client UUID to bind (always the queue item's `id`). */
  docId: string;
  /** §7.2 opaque host identity — the host fails closed on mismatch. */
  ownerKey: string;
  /** == blob.size; becomes the signed `z=`. */
  size: number;
  /** Must be on the server's §5.3 allowlist (API.md §9.7). */
  mime: string;
  /** Host MUST sign it: completion verifies it (§6, API.md §3.3 step 14). */
  sha256: string;
}

/**
 * §7.2 — thrown (or named) by the host's Authorizer when `ownerKey` does not
 * match the authenticated subject. The engine marks the item
 * `failed{blocked: identity}` and never uploads it.
 */
export class IdentityMismatchError extends Error {
  override readonly name = 'IdentityMismatchError';

  constructor(message = 'ownerKey does not match the authenticated subject') {
    super(message);
  }
}

/** §3 — injectable clock. Tests inject a fake; `setTimeout` is used for backoff wakeups only. */
export interface Clock {
  /** Unix milliseconds. */
  now(): number;
  setTimeout(handler: () => void, timeoutMs: number): unknown;
  clearTimeout(handle: unknown): void;
}

/** §3/§10 — injectable logger. The engine NEVER logs URLs, query strings, metadata, or file contents. */
export interface Logger {
  debug(message: string, fields?: Record<string, unknown>): void;
  info(message: string, fields?: Record<string, unknown>): void;
  warn(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
}

/**
 * §3 — host-provided (or default IndexedDB) persistence backend. Records are
 * full `QueueItem`s keyed by `id`; the storage layer has no opinion on state.
 * `loadAll` returns records in any order, including records whose
 * `protocolVersion` this engine does not know (§9 — the engine refuses those
 * without rewriting or deleting them).
 */
export interface QueueStorage {
  open(): Promise<void>;
  loadAll(): Promise<QueueItem[]>;
  put(item: QueueItem): Promise<void>;
  delete(id: string): Promise<void>;
  close(): Promise<void>;
}

/** §3/§5.2 — host metadata hand-off, delivered at-least-once until it resolves. */
export interface OfflineQueueHooks {
  onCommitted(item: QueueItemView): Promise<void>;
}

/** `discarded` events carry a transient view — the record is already deleted, so the state is never persisted. */
export type DiscardedItemView = Omit<QueueItemView, 'state'> & { state: 'discarded' };

export type StateChange =
  | { item: QueueItemView; type: 'enqueue' | 'transition' }
  | { item: DiscardedItemView; type: 'discarded' };

export interface OfflineQueue {
  /** §3 — engine-generated id, returned to the host. */
  enqueue(input: EnqueueInput): Promise<QueueItemView>;
  /** §3 — blob-less views, oldest-first. */
  items(): Promise<QueueItemView[]>;
  /** §5.2 — retry(id): clears backoff on retryable/blocked; no-op for permanent unless `force`. */
  retry(id: string, options?: { force?: boolean }): Promise<RetryResult>;
  /** §5.2/§8 — user action: deletes blob + record for any state. */
  discard(id: string): Promise<boolean>;
  /** §8 — the only writer of deletions besides `discard`/`clear`. */
  prune(): Promise<PruneResult>;
  /** §7.2 (OQ-2) — logout policy support: deletes every record + blob. */
  clear(): Promise<void>;
  /** §7.2 — freeze syncing (no user signed in). Enqueue still works. */
  suspend(reason: string): void;
  resume(): void;
  /** Drain entry point. E1: called after enqueue and by the backoff wakeup; E2 wires triggers here. */
  sync(): Promise<void>;
  /** §4 — surfaces navigator.storage.estimate() (null when unavailable). */
  storageEstimate(): Promise<StorageEstimate | null>;
  onStateChange(cb: (change: StateChange) => void): () => void;
}

export interface EnqueueInput {
  kind: string;
  file: Blob;
  mime: string;
  filename?: string;
  /**
   * Optional host-precomputed sha256 (64-hex lowercase). The engine trusts it
   * at enqueue and still re-verifies against the blob before the first
   * attempt (§6), so a wrong value fails `blob-missing` before any network
   * call. Interpretation of the §3 sketch's `hashBytes?` — the sketch is
   * "types, not code".
   */
  hashBytes?: string;
  metadata?: unknown;
}

export interface RetryResult {
  accepted: boolean;
  /** Set when not accepted: why the retry was refused (the failure itself for permanent items). */
  reason?: QueueFailure | { code: 'not-found' | 'not-retriable'; message: string };
}

export interface PruneResult {
  /** done items whose settle window elapsed — blob deleted (record kept, §8). */
  blobsDeleted: number;
}
