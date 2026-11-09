//! State machine, scheduler, retry/backoff, retention (docs/OFFLINE-SYNC.md
//! §5.2, §5.5, §5.6, §7.2, §8; versioning rules live in version.ts).
//!
//! §5.2 state machine (the persisted transitions):
//!
//!   queued ─→ preparing ─→ uploading ─→ uploaded ─→ done
//!     │           │             │            │
//!     │           │             └─→ failed {retryable} ─(backoff)→ preparing
//!     │           ├─→ failed {permanent: schema | blob-missing}
//!     │           └─→ failed {blocked: quota | identity | reconcile | unsupported}
//!     └─→ failed {permanent: oversize}                    (at enqueue, §5.6)
//!
//! `uploaded` means bytes are safely in DokumenQ (committedAt set); `done`
//! means the host has recorded them (onCommitted resolved). The engine keeps
//! the uploaded record until the host acknowledges and delivers onCommitted
//! at-least-once across opens and retries (§5.2) — commit delivery is
//! deliberately uncapped (never silently done; the user has `discard`).
//!
//! Scheduling (§5.5): one item in flight per instance, oldest-first,
//! re-authorizing per attempt; exponential full-jitter backoff (30 s →
//! 15 min defaults, reset on success only) with `Retry-After` always winning
//! over the curve; `config.maxAttempts` (default 8) → blocked(retry-exhausted).
//! Leader election / per-item claims / trigger wiring are E2 — `sync()` is
//! the single drain entry point an E2 leader wraps.
//!
//! Retention (§8): the blob is deleted immediately after the bytes are
//! committed; `prune()` enforces the §8 table (done-item blobs after the
//! settle window) and is the only writer of deletions besides
//! `discard`/`clear`; eviction is permanent(blob-missing), never a retry.

import type {
  Authorizer,
  Clock,
  Logger,
  OfflineQueueHooks,
  PruneResult,
  QueueFailure,
  QueueItem,
  QueueItemView,
  QueueStorage,
  RetryResult,
  StateChange,
} from './types.ts';
import { isAllowedMime, normalizeMime, safeErrorMessage, sanitizeFilename, executeUploadAttempt, sha256Hex } from './upload.ts';
import type { ResolvedConfig } from './config.ts';
import { isKnownVersion, mayWriteRecord, PROTOCOL_VERSION, unsupportedVersionFailure } from './version.ts';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export function newQueueId(): string {
  // §4 — engine-generated UUID v4; the host never supplies it. The server
  // canonicalizes UUID doc_ids to lowercase (API.md §4.1), so lowercase here
  // is also the canonical wire form under OQ-3(i).
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // RFC 4122 variant
  const h = [...bytes].map((b) => b.toString(16).padStart(2, '0'));
  return `${h.slice(0, 4).join('')}-${h.slice(4, 6).join('')}-${h.slice(6, 8).join('')}-${h.slice(8, 10).join('')}-${h
    .slice(10, 16)
    .join('')}`;
}

function isBlobLike(value: unknown): value is Blob {
  return (
    value !== null &&
    typeof value === 'object' &&
    typeof (value as Blob).arrayBuffer === 'function' &&
    typeof (value as Blob).size === 'number'
  );
}

export function toView(item: QueueItem): QueueItemView {
  const { blob, ...rest } = item;
  return { ...rest, hasBlob: blob !== null };
}

/** View of an unknown-version item (§9): blocked in MEMORY only, record untouched. */
function toForeignView(item: QueueItem): QueueItemView {
  return { ...toView(item), state: 'failed', failure: unsupportedVersionFailure(item) };
}

export interface EngineDeps {
  config: ResolvedConfig;
  authorizer: Authorizer;
  ownerKey: string;
  storage: QueueStorage;
  clock: Clock;
  logger: Logger;
  hooks?: OfflineQueueHooks;
  fetchImpl?: typeof fetch;
  emit(change: StateChange): void;
}

export class OfflineEngine {
  private readonly config: ResolvedConfig;
  private readonly authorizer: EngineDeps['authorizer'];
  private readonly ownerKey: string;
  private readonly storage: QueueStorage;
  private readonly clock: Clock;
  private readonly logger: Logger;
  private readonly hooks?: OfflineQueueHooks;
  private readonly fetchImpl: typeof fetch;
  private readonly emitChange: (change: StateChange) => void;

  /** Known-version records — the engine may write these. */
  private records = new Map<string, QueueItem>();
  /** §9 — unknown-version records: read-only forever, surfaced blocked. */
  private foreign = new Map<string, QueueItem>();
  private suspended = false;
  private suspendReason: string | null = null;
  private draining = false;
  private wakeupHandle: unknown = null;

  constructor(deps: EngineDeps) {
    this.config = deps.config;
    this.authorizer = deps.authorizer;
    this.ownerKey = deps.ownerKey;
    this.storage = deps.storage;
    this.clock = deps.clock;
    this.logger = deps.logger;
    this.hooks = deps.hooks;
    this.fetchImpl = deps.fetchImpl ?? ((...a) => fetch(...a));
    this.emitChange = deps.emit;
  }

  /** Open storage, load records, apply §9 refusal and crash recovery. */
  async load(): Promise<void> {
    await this.storage.open();
    const loaded = await this.storage.loadAll();
    const seen = new Set<string>();
    for (const item of loaded) {
      if (seen.has(item.id)) {
        // Corrupt storage (duplicate keyPath keys cannot happen in IndexedDB;
        // a custom backend could): refuse loudly rather than guess.
        throw new Error(`storage returned duplicate queue item id ${item.id}`);
      }
      seen.add(item.id);
      if (!isKnownVersion(item)) {
        // §9 — unknown-newer item: never rewrite, never delete; blocked
        // overlay in memory only.
        this.foreign.set(item.id, item);
        this.logger.warn('item.unknown-version', { itemId: item.id, protocolVersion: item.protocolVersion });
        continue;
      }
      // Crash recovery: an item stuck mid-flight from a crashed run goes
      // back to queued and re-runs the attempt — safe under OQ-3(i) because
      // the re-PUT reconciles through the 409 payload (§5.1). The record is
      // owned (registered) BEFORE any recovery write so the persist()
      // ownership guard passes (E1-A1).
      this.records.set(item.id, item);
      if (item.state === 'preparing' || item.state === 'uploading') {
        item.state = 'queued';
        item.failure = null;
        item.nextAttemptAt = 0;
        await this.persist(item);
        this.logger.info('item.recovered', { itemId: item.id, from: 'mid-flight' });
      } else if (item.state === 'failed' && item.failure === null) {
        item.failure = { class: 'retryable', code: 'network', message: 'recovered without failure detail' };
        await this.persist(item);
      }
    }
    this.logger.info('queue.loaded', {
      items: this.records.size,
      foreignItems: this.foreign.size,
      store: 'dokumenq-offline-v1',
    });
  }

  // ---------------------------------------------------------------- queue ops

  /** §3/§4/§5.6 — enqueue. Programmer-invalid input throws; per-item failures (oversize) return a failed item. */
  async enqueue(input: {
    kind: unknown;
    file: unknown;
    mime: unknown;
    filename?: unknown;
    hashBytes?: unknown;
    metadata?: unknown;
  }): Promise<QueueItemView> {
    if (typeof input.kind !== 'string' || input.kind.trim().length === 0) {
      throw new TypeError('enqueue: kind must be a non-empty string');
    }
    if (!isBlobLike(input.file)) {
      throw new TypeError('enqueue: file must be a Blob');
    }
    if (typeof input.mime !== 'string' || input.mime.trim().length === 0) {
      throw new TypeError('enqueue: mime must be a non-empty string');
    }
    if (input.filename !== undefined && typeof input.filename !== 'string') {
      throw new TypeError('enqueue: filename must be a string when present');
    }
    let providedSha: string | null = null;
    if (input.hashBytes !== undefined) {
      if (typeof input.hashBytes !== 'string' || !SHA256_HEX.test(input.hashBytes)) {
        throw new TypeError('enqueue: hashBytes must be a 64-hex lowercase sha256 when present');
      }
      providedSha = input.hashBytes.toLowerCase();
    }

    const now = this.clock.now();
    const mime = normalizeMime(input.mime);
    const item: QueueItem = {
      id: newQueueId(),
      serverDocId: null,
      ownerKey: this.ownerKey,
      kind: input.kind,
      blob: null,
      mime,
      filename: input.filename === undefined ? null : sanitizeFilename(input.filename),
      sha256: null,
      bytes: input.file.size,
      metadata: input.metadata,
      state: 'queued',
      failure: null,
      attempts: 0,
      nextAttemptAt: 0,
      createdAt: now,
      committedAt: null,
      syncedAt: null,
      protocolVersion: PROTOCOL_VERSION,
    };
    // Own the record BEFORE the first persist (E1-A1): the ownership guard in
    // persist() skips any write-back for a record the engine no longer holds.
    this.records.set(item.id, item);

    if (input.file.size > this.config.maxUploadBytes) {
      // §5.6 — oversize fails at enqueue, BEFORE the blob is stored, with the
      // limit surfaced. Not hashed (§6 memory bound) — no bytes are kept.
      item.blob = null;
      item.state = 'failed';
      item.failure = {
        class: 'permanent',
        code: 'oversize',
        message: `file is ${input.file.size} bytes, over config.maxUploadBytes (${this.config.maxUploadBytes})`,
      };
      await this.persist(item);
      if (!this.owns(item)) return toView(item); // cleared during enqueue — never surfaced
      const view = toView(item); // snapshot BEFORE the detached drain can mutate the record
      this.emitChange({ type: 'enqueue', item: view });
      this.logger.info('item.enqueued', { itemId: item.id, failed: 'oversize' });
      void this.kick();
      return view;
    }

    // §6 — sha256 at enqueue (WebCrypto). A host-provided hashBytes is
    // trusted here and re-verified against the blob before the first attempt.
    item.blob = input.file;
    item.sha256 = providedSha ?? (await sha256Hex(await input.file.arrayBuffer()));
    await this.persist(item);
    if (!this.owns(item)) return toView(item); // cleared during hashing — never surfaced
    const view = toView(item); // snapshot BEFORE the detached drain can mutate the record
    this.emitChange({ type: 'enqueue', item: view });
    this.logger.info('item.enqueued', { itemId: item.id, bytes: item.bytes });
    void this.kick(); // enqueue schedules a drain (§5.5); E2 wires more triggers to sync().
    return view;
  }

  /** §3 — blob-less views, oldest-first, including §9-refused foreign items. */
  async items(): Promise<QueueItemView[]> {
    const views = [
      ...[...this.records.values()].map(toView),
      ...[...this.foreign.values()].map(toForeignView),
    ];
    views.sort((a, b) => (a.createdAt - b.createdAt) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    return views;
  }

  /** §5.2 — retry(id). Clears backoff for retryable/blocked; no-op for permanent unless force. */
  async retry(id: string, options?: { force?: boolean }): Promise<RetryResult> {
    const item = this.records.get(id);
    if (item === undefined) {
      // Unknown-version items are also refused: never rewritten, never deleted (§9).
      return { accepted: false, reason: { code: 'not-found', message: `no retriable item with id ${id}` } };
    }
    if (item.state !== 'failed') {
      return {
        accepted: false,
        reason: { code: 'not-retriable', message: `item is ${item.state}; only failed items can be retried` },
      };
    }
    const failure = item.failure;
    if (failure === null) {
      return { accepted: false, reason: { code: 'not-retriable', message: 'item has no failure recorded' } };
    }

    if (failure.class === 'permanent') {
      if (options?.force !== true) {
        // §5.2 — a permanent cause is only re-evaluated by retry(id, {force}).
        return { accepted: false, reason: failure };
      }
      return this.forceRetry(item);
    }

    // retryable + blocked: clear backoff and re-queue. Blocked items re-derive
    // their state on the next attempt (the host re-checks identity; a still-
    // full quota answers 413 again), so fail-closed is preserved (§7.2).
    const attempts = failure.code === 'retry-exhausted' ? 0 : item.attempts;
    item.state = 'queued';
    item.failure = null;
    item.attempts = attempts;
    item.nextAttemptAt = 0;
    await this.persist(item);
    this.emitChange({ type: 'transition', item: toView(item) });
    this.logger.info('item.retried', { itemId: item.id, wasCode: failure.code });
    void this.kick();
    return { accepted: true };
  }

  /** §5.2 — force retry re-runs the enqueue checks before any network call. */
  private async forceRetry(item: QueueItem): Promise<RetryResult> {
    const checks: QueueFailure | null = this.reRunEnqueueChecks(item);
    if (checks !== null) {
      item.state = 'failed';
      item.failure = checks;
      item.nextAttemptAt = 0;
      await this.persist(item);
      this.emitChange({ type: 'transition', item: toView(item) });
      return { accepted: false, reason: checks };
    }
    item.state = 'queued';
    item.failure = null;
    item.attempts = 0; // reserved for host-configuration changes: a fresh batch (§5.5 curve restarts)
    item.nextAttemptAt = 0;
    await this.persist(item);
    this.emitChange({ type: 'transition', item: toView(item) });
    this.logger.info('item.retried', { itemId: item.id, wasCode: 'force' });
    void this.kick();
    return { accepted: true };
  }

  private reRunEnqueueChecks(item: QueueItem): QueueFailure | null {
    // §5.6 — oversize re-check against the CURRENT config (a raised cap may unblock).
    const size = item.blob !== null ? item.blob.size : item.bytes;
    if (size > this.config.maxUploadBytes) {
      return {
        class: 'permanent',
        code: 'oversize',
        message: `file is ${size} bytes, over config.maxUploadBytes (${this.config.maxUploadBytes})`,
      };
    }
    // §5.2/§12 — mime re-check against the CURRENT allowlist (a new allowlist may unblock).
    if (!isAllowedMime(item.mime)) {
      return {
        class: 'permanent',
        code: 'schema',
        message: `mime ${item.mime} is not on the server allowlist (docs/OFFLINE-SYNC.md §12)`,
      };
    }
    // NOTE: blob presence is deliberately NOT an enqueue check (§5.2 scopes
    // force-retry to the enqueue checks). An oversize item's blob was never
    // stored (§5.6) and an evicted blob cannot come back — the preparing
    // phase classifies both as permanent(blob-missing) on the next drain,
    // without any network call (§8).
    return null;
  }

  /** §5.2/§8 — user action: deletes blob + record for any state. */
  async discard(id: string): Promise<boolean> {
    if (this.foreign.has(id)) {
      // §9 — unknown-version items are never deleted by an older engine.
      return false;
    }
    const item = this.records.get(id);
    if (item === undefined) return false;
    this.records.delete(id);
    await this.storage.delete(id);
    this.emitChange({ type: 'discarded', item: { ...toView(item), state: 'discarded', hasBlob: false } });
    this.logger.info('item.discarded', { itemId: id, wasState: item.state });
    return true;
  }

  /** §8 — enforces the retention table; the only writer of deletions besides discard/clear. */
  async prune(): Promise<PruneResult> {
    const now = this.clock.now();
    let blobsDeleted = 0;
    for (const item of [...this.records.values()]) {
      if (item.blob === null) continue;
      // §8 uploaded — "delete after commit … immediately after 201"; sweeps
      // a blob a crash left behind between the 201 and the blob deletion.
      // §8 done — delete after a settle window (default 0: the 201 is
      // authoritative); record kept for display (§8).
      const eligibleAt =
        item.state === 'uploaded'
          ? 0
          : item.state === 'done'
            ? (item.syncedAt ?? item.committedAt ?? item.createdAt) + this.config.doneSettleMs
            : null;
      if (eligibleAt === null || now < eligibleAt) continue;
      item.blob = null;
      await this.persist(item);
      blobsDeleted++;
      this.emitChange({ type: 'transition', item: toView(item) });
      this.logger.info('item.pruned-blob', { itemId: item.id, state: item.state });
    }
    return { blobsDeleted };
  }

  /** §7.2 (OQ-2) — logout policy support: deletes every known record + blob. Unknown-version records survive (§9). */
  async clear(): Promise<void> {
    const ids = [...this.records.keys()];
    for (const id of ids) {
      this.records.delete(id);
      await this.storage.delete(id);
    }
    this.logger.info('queue.cleared', { items: ids.length, foreignKept: this.foreign.size });
  }

  /** §7.2 — freeze syncing (no user signed in). Enqueue still works. */
  suspend(reason: string): void {
    this.suspended = true;
    this.suspendReason = reason;
    if (this.wakeupHandle !== null) {
      this.clock.clearTimeout(this.wakeupHandle);
      this.wakeupHandle = null;
    }
    this.logger.info('queue.suspended', {});
  }

  resume(): void {
    this.suspended = false;
    this.suspendReason = null;
    this.logger.info('queue.resumed', {});
    void this.kick();
  }

  // ------------------------------------------------------------- scheduling

  /** Drain entry point (§5.5). E2 wraps this with leader election and triggers. */
  async sync(): Promise<void> {
    if (this.suspended) {
      this.logger.debug('sync.skipped', { reason: 'suspended' });
      return;
    }
    if (this.draining) return; // concurrency 1 per instance (§5.5)
    this.draining = true;
    try {
      // One attempt per item per pass (§5.5: drain oldest-first, one item at
      // a time; a failed item waits out its backoff — full jitter can be ~0,
      // so the pass must not re-pick what it just failed).
      const visited = new Set<string>();
      for (;;) {
        if (this.suspended) break; // §7.2 — freeze syncing; in-flight attempt finishes
        const item = this.pickNext(visited);
        if (item === undefined) break;
        visited.add(item.id);
        try {
          if (item.committedAt !== null) {
            await this.deliverCommit(item);
          } else {
            await this.runUploadAttempt(item);
          }
        } catch (err) {
          // Defensive: an engine bug (or a closed storage under a detached
          // drain / late wakeup) must not wedge the drain or surface as an
          // unhandled rejection — the failure record is best-effort here.
          this.logger.error('attempt.internal-error', { itemId: item.id, error: err instanceof Error ? err.message : String(err) });
          try {
            await this.applyFailure(item, {
              class: 'retryable',
              code: 'server',
              message: 'internal engine error during attempt; retrying with backoff',
            });
          } catch (persistErr) {
            this.logger.error('attempt.failure-persist-error', {
              itemId: item.id,
              error: persistErr instanceof Error ? persistErr.message : String(persistErr),
            });
          }
        }
      }
    } finally {
      this.draining = false;
      this.scheduleWakeup();
    }
  }

  /** Drainable = queued, failed{retryable}, or uploaded (commit pending); due by nextAttemptAt; oldest-first. */
  private pickNext(visited?: ReadonlySet<string>): QueueItem | undefined {
    const now = this.clock.now();
    let best: QueueItem | undefined;
    for (const item of this.records.values()) {
      if (visited?.has(item.id)) continue;
      const drainable =
        item.state === 'queued' ||
        item.state === 'uploaded' ||
        (item.state === 'failed' && item.failure?.class === 'retryable');
      if (!drainable) continue;
      if (item.nextAttemptAt > now) continue;
      if (best === undefined || item.createdAt < best.createdAt || (item.createdAt === best.createdAt && item.id < best.id)) {
        best = item;
      }
    }
    return best;
  }

  /** §5.5 — a single wakeup timer at the earliest nextAttemptAt (no thundering herd; E2 triggers re-enter via sync()). */
  private scheduleWakeup(): void {
    if (this.suspended || this.draining) return;
    if (this.wakeupHandle !== null) {
      this.clock.clearTimeout(this.wakeupHandle);
      this.wakeupHandle = null;
    }
    const now = this.clock.now();
    let earliest = Number.POSITIVE_INFINITY;
    for (const item of this.records.values()) {
      const drainable =
        item.state === 'queued' ||
        item.state === 'uploaded' ||
        (item.state === 'failed' && item.failure?.class === 'retryable');
      if (!drainable) continue;
      if (item.nextAttemptAt <= now) {
        earliest = 0; // due now but skipped while suspended/draining — re-check shortly
        break;
      }
      earliest = Math.min(earliest, item.nextAttemptAt - now);
    }
    if (!Number.isFinite(earliest)) return;
    this.wakeupHandle = this.clock.setTimeout(() => {
      this.wakeupHandle = null;
      void this.sync();
    }, Math.max(1, earliest));
  }

  /** Fire-and-forget drain (enqueue/retry/resume). */
  private async kick(): Promise<void> {
    await this.sync();
  }

  // ----------------------------------------------------------- state machine

  /** queued/failed{retryable} → preparing → uploading → uploaded (§5.2), then commit delivery. */
  private async runUploadAttempt(item: QueueItem): Promise<void> {
    // §5.3/§5.5 — attempts exhausted → blocked(retry-exhausted): user-initiated
    // retry(id), not silent discard.
    if (item.attempts >= this.config.maxAttempts) {
      await this.applyFailure(item, {
        class: 'blocked',
        code: 'retry-exhausted',
        message: `attempt cap (${this.config.maxAttempts}) reached; retry(id) starts a fresh batch`,
      });
      return;
    }

    item.state = 'preparing';
    item.failure = null;
    await this.persist(item);
    this.emitChange({ type: 'transition', item: toView(item) });

    // §5.2 preparing → failed{permanent: schema | blob-missing}.
    if (!isAllowedMime(item.mime)) {
      await this.applyFailure(item, {
        class: 'permanent',
        code: 'schema',
        message: `mime ${item.mime} is not on the server allowlist (docs/OFFLINE-SYNC.md §12)`,
      });
      return;
    }
    if (item.blob === null || item.blob.size === 0 || item.blob.size !== item.bytes) {
      // §8 — eviction is a first-class failure, not a retry.
      await this.applyFailure(item, {
        class: 'permanent',
        code: 'blob-missing',
        message: 'blob is unreadable, zero-length, or of the wrong size; re-capture the file (§8)',
      });
      return;
    }
    let bytes: ArrayBuffer;
    try {
      bytes = await item.blob.arrayBuffer();
    } catch {
      await this.applyFailure(item, {
        class: 'permanent',
        code: 'blob-missing',
        message: 'blob could not be read (evicted or corrupt); re-capture the file (§8)',
      });
      return;
    }
    if (item.sha256 === null) {
      await this.applyFailure(item, {
        class: 'permanent',
        code: 'schema',
        message: 'item has no recorded sha256',
      });
      return;
    }
    if (item.attempts === 0) {
      // §6 — the SINGLE re-verify before the first attempt (the blob can be
      // evicted/corrupted between sessions); never per retry: re-hashing on
      // every backoff step is a battery/CPU burn (§6).
      const actual = await sha256Hex(bytes);
      if (actual !== item.sha256) {
        await this.applyFailure(item, {
          class: 'permanent',
          code: 'blob-missing',
          message: 'blob content does not match the recorded digest; re-capture the file (§6/§8)',
        });
        return;
      }
    }

    // The attempt has network work ahead of it — it consumes one attempt (§5.5).
    item.attempts += 1;
    await this.persist(item);

    const outcome = await executeUploadAttempt({
      item,
      bytes,
      authorizer: this.authorizer,
      baseUrl: this.config.baseUrl,
      uploadTimeoutMs: this.config.uploadTimeoutMs,
      clock: this.clock,
      fetchImpl: this.fetchImpl,
      onAuthorized: async (docId) => {
        // §2.1/§4 — the response docId is the document id the URL targets:
        // recorded verbatim, never assumed to equal the queue id (§5.1).
        // preparing → uploading fires when authorize() returned a URL (§5.2).
        item.serverDocId = docId;
        item.state = 'uploading';
        await this.persist(item);
        this.emitChange({ type: 'transition', item: toView(item) });
      },
    });

    if (outcome.kind === 'committed') {
      // E1-A1 — clear()/discard(id) may have landed while the PUT was in
      // flight: an abandoned outcome writes nothing back, emits nothing, and
      // never reaches onCommitted. §5.2 pins discard as "deletes record +
      // blob"; resurrection would defeat it and re-upload against user intent.
      if (!this.owns(item)) {
        this.logger.info('attempt.abandoned-after-commit', { itemId: item.id, via: outcome.via });
        return;
      }
      // §5.2 uploading → uploaded: bytes are safely in DokumenQ.
      item.state = 'uploaded';
      item.committedAt = this.clock.now();
      item.failure = null;
      // §8 — blob deleted immediately after commit; the record keeps
      // serverDocId, size, sha256, committedAt until the host acknowledges.
      item.blob = null;
      await this.persist(item);
      this.emitChange({ type: 'transition', item: toView(item) });
      this.logger.info('attempt.committed', { itemId: item.id, via: outcome.via, serverDocId: outcome.serverDocId });
      await this.deliverCommit(item);
      return;
    }

    if (outcome.failure.class === 'blocked') {
      // E1-B1 — a blocked outcome consumes no attempt budget: §5.3 scopes the
      // cap to "attempts exhausted" of the automatic retryable drain curve,
      // and a blocked item is not failing to retry (it is not retryable by
      // definition). Without this, repeated manual retries of blocked(identity)
      // / blocked(quota) would reclassify the user-visible reason as
      // blocked(retry-exhausted) after maxAttempts flips of the same switch.
      item.attempts -= 1;
    }
    await this.applyFailure(item, outcome.failure);
  }

  /** uploaded → done via onCommitted; rejection/timeout → failed{retryable: commit-failed} with backoff (§5.2). */
  private async deliverCommit(item: QueueItem): Promise<void> {
    // E1-A1 — a discard/clear between pickNext (or the committed branch) and
    // this call leaves the item orphaned; deliver nothing.
    if (!this.owns(item)) {
      this.logger.info('commit.abandoned', { itemId: item.id });
      return;
    }
    const view = toView(item);
    if (this.hooks?.onCommitted === undefined) {
      // No host record to create: the commit is acknowledged trivially.
      item.state = 'done';
      item.syncedAt = this.clock.now();
      item.failure = null;
      await this.persist(item);
      this.emitChange({ type: 'transition', item: toView(item) });
      return;
    }
    try {
      await this.withTimeout(this.hooks.onCommitted(view), this.config.commitTimeoutMs);
      // §5.2 uploaded → done: the host's create-if-absent succeeded.
      item.state = 'done';
      item.syncedAt = this.clock.now();
      item.failure = null;
      await this.persist(item);
      this.emitChange({ type: 'transition', item: toView(item) });
      this.logger.info('item.done', { itemId: item.id });
    } catch (err) {
      // §5.2 uploaded → failed{retryable}: retried on the next open with
      // backoff; at-least-once across opens; NEVER silently done. Commit
      // deliveries are uncapped — the bytes are already safe; the user has discard.
      await this.applyFailure(item, {
        class: 'retryable',
        code: 'commit-failed',
        message: `host onCommitted rejected or timed out: ${safeErrorMessage(err)}`,
      });
    }
  }

  private async withTimeout(promise: Promise<void>, ms: number): Promise<void> {
    let timer: unknown;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_, reject) => {
          timer = this.clock.setTimeout(() => reject(new Error('onCommitted timed out')), ms);
        }),
      ]);
    } finally {
      this.clock.clearTimeout(timer);
    }
  }

  /** failed{…} + backoff bookkeeping (§5.5): Retry-After wins; else exponential full jitter, capped. */
  private async applyFailure(item: QueueItem, failure: QueueFailure): Promise<void> {
    // E1-A1 — the record may have been cleared/discarded while the attempt
    // ran (the drain holds the item reference across awaits): an abandoned
    // failure must not resurrect it in memory or storage.
    if (!this.owns(item)) {
      this.logger.info('attempt.failure-abandoned', { itemId: item.id, code: failure.code });
      return;
    }
    item.state = 'failed';
    item.failure = failure;
    const now = this.clock.now();
    if (failure.class === 'retryable') {
      if (failure.code === 'rate-limited' && failure.retryAfter !== undefined) {
        // §5.3/§5.5 — Retry-After must be honoured (≥ 1 s) and wins over the curve.
        item.nextAttemptAt = now + Math.max(1, failure.retryAfter) * 1000;
      } else {
        // Exponential with full jitter, capped; reset on success only (§5.5).
        const cap = this.config.backoffMaxMs;
        const ceiling = Math.min(cap, this.config.backoffBaseMs * Math.pow(2, Math.max(0, item.attempts - 1)));
        item.nextAttemptAt = now + Math.floor(this.config.random() * ceiling);
      }
    } else {
      item.nextAttemptAt = 0;
    }
    await this.persist(item);
    this.emitChange({ type: 'transition', item: toView(item) });
    this.logger.info('attempt.failed', {
      itemId: item.id,
      class: failure.class,
      code: failure.code,
      attempts: item.attempts,
      retryInMs: item.nextAttemptAt - now,
    });
  }

  /**
   * E1-A1 — the engine owns a record only while `records` holds that exact
   * object. The drain holds item references across awaits, so a clear() or
   * discard(id) that lands mid-attempt orphans the in-flight record; every
   * write-back checks this and stands down instead of resurrecting the
   * deleted record (which would re-upload against user intent, §5.2).
   */
  private owns(item: QueueItem): boolean {
    return this.records.get(item.id) === item;
  }

  /**
   * Write-through persistence. Unknown-version records are NEVER written
   * (§9); records the engine no longer owns are NEVER written back (E1-A1).
   * Callers must register the item in `records` before the first persist.
   */
  private async persist(item: QueueItem): Promise<void> {
    if (!mayWriteRecord(item)) {
      // Unreachable: foreign items never enter this.records.
      throw new Error(`refusing to write record ${item.id} with unknown protocolVersion ${item.protocolVersion} (§9)`);
    }
    if (!this.owns(item)) {
      // Abandoned mid-attempt (clear()/discard(id) raced the drain): the
      // deleted record stays deleted — skip the write-back silently.
      this.logger.debug('persist.skipped-abandoned', { itemId: item.id, state: item.state });
      return;
    }
    await this.storage.put(item);
  }

  /** Test/diagnostic surface: the suspended reason (host UI), or null. */
  get suspendedReason(): string | null {
    return this.suspendReason;
  }
}

export function isUuidV4(value: string): boolean {
  return UUID_V4.test(value);
}
