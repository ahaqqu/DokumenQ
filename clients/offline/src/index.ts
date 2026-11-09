//! Public API of the offline sync engine — docs/OFFLINE-SYNC.md §3.
//!
//! `createOfflineQueue({ authorizer, ownerKey, storage?, clock?, logger?,
//! hooks?, config })` wires the injected boundaries (§2.1 Authorizer, §3
//! storage/clock/logger) to the engine (state machine, §5.2), the queue
//! (persistence, §4), and the retention rules (§8).
//!
//! §2 boundary, restated: this package NEVER holds app tokens, never calls
//! `POST /v1/authorize` itself, and never persists credentials, tokens,
//! headers, or pre-signed URLs. Config keys carrying credential-shaped names
//! fail loudly at construction (§2) — see config.ts.
//!
//! The host consumes this package as a version-pinned SOURCE dependency (a
//! git dependency at an immutable SHA; this repo is private, no registry, §3).
//! E2 adds sync triggers, multi-tab leader election, and SW wake glue on top
//! of `queue.sync()`; E3 adds migrations + the integration guide.

import { OfflineEngine, toView } from './engine.ts';
import { defaultClock, defaultLogger, resolveConfig } from './config.ts';
import { createIndexedDbStorage, createMemoryStorage } from './queue.ts';
import { isAllowedMime, MEDIA_ALLOWLIST, normalizeMime, sanitizeFilename } from './upload.ts';
import { IDB_DB_NAME, IDB_STORE_NAME, PROTOCOL_VERSION } from './version.ts';
import { IdentityMismatchError } from './types.ts';
import type {
  Authorizer,
  Clock,
  EnqueueInput,
  Logger,
  OfflineQueue,
  OfflineQueueHooks,
  QueueStorage,
  StateChange,
} from './types.ts';
import type { OfflineQueueConfig } from './config.ts';

export type {
  Authorizer,
  AuthorizeOp,
  Clock,
  EnqueueInput,
  FailureClass,
  FailureCode,
  Logger,
  OfflineQueue,
  OfflineQueueHooks,
  QueueFailure,
  QueueItem,
  QueueItemView,
  QueueStorage,
  StateChange,
} from './types.ts';
export type { OfflineQueueConfig } from './config.ts';

export { IdentityMismatchError };
export { createIndexedDbStorage, createMemoryStorage };
export { isAllowedMime, MEDIA_ALLOWLIST, normalizeMime, sanitizeFilename };
export { IDB_DB_NAME, IDB_STORE_NAME, PROTOCOL_VERSION };

export interface CreateOfflineQueueOptions {
  /** §2.1 — the closed Authorizer contract. The host implements it; the engine never mints URLs itself. */
  authorizer: Authorizer;
  /** §7.2 (OQ-2) — opaque host identity, frozen for the queue's lifetime; stamped on every item at enqueue. */
  ownerKey: string;
  /** §3 — persistence backend. Default: IndexedDB (§4). */
  storage?: QueueStorage;
  /** §3 — injectable clock (tests inject a fake). */
  clock?: Clock;
  /** §3/§10 — injectable logger; the engine never logs URLs, query strings, metadata, or file contents. */
  logger?: Logger;
  /** §3/§5.2 — host metadata hand-off; required by any host that creates a record. */
  hooks?: OfflineQueueHooks;
  /** §3 — `{ baseUrl, maxUploadBytes, maxAttempts?, backoff?, concurrency? }`; credential-shaped keys throw (§2). */
  config: OfflineQueueConfig;
  /** Test seam: fetch implementation (defaults to global fetch). */
  fetchImpl?: typeof fetch;
}

/**
 * Construct the offline queue (§3). Loads existing records from storage,
 * applies the §9 unknown-version refusal and crash recovery, and returns a
 * queue ready to enqueue. Async because storage opens here.
 */
export async function createOfflineQueue(options: CreateOfflineQueueOptions): Promise<OfflineQueue> {
  if (typeof options.authorizer !== 'function' && (options.authorizer?.authorize ?? null) === null) {
    throw new TypeError('createOfflineQueue: authorizer is required (§2.1)');
  }
  if (typeof options.ownerKey !== 'string' || options.ownerKey.trim().length === 0) {
    throw new TypeError('createOfflineQueue: ownerKey must be a non-empty string (§7.2, OQ-2)');
  }
  const config = resolveConfig(options.config);
  const storage = options.storage ?? createIndexedDbStorage();
  const clock = options.clock ?? defaultClock;
  const logger = options.logger ?? defaultLogger;

  const listeners = new Set<(change: StateChange) => void>();
  const engine = new OfflineEngine({
    config,
    authorizer: options.authorizer,
    ownerKey: options.ownerKey,
    storage,
    clock,
    logger,
    hooks: options.hooks,
    fetchImpl: options.fetchImpl,
    emit: (change) => {
      for (const listener of listeners) {
        try {
          listener(change);
        } catch {
          // A listener must never break the state machine.
        }
      }
    },
  });
  await engine.load();

  return {
    enqueue: (input: EnqueueInput) => engine.enqueue(input),
    items: () => engine.items(),
    retry: (id, options2) => engine.retry(id, options2),
    discard: (id) => engine.discard(id),
    prune: () => engine.prune(),
    clear: () => engine.clear(),
    suspend: (reason) => engine.suspend(reason),
    resume: () => engine.resume(),
    sync: () => engine.sync(),
    storageEstimate: async () => {
      // §4 — the queue asks navigator.storage.persist() on open and surfaces
      // estimate() to the host; neither is a storage guarantee (§8).
      try {
        return (await navigator?.storage?.estimate?.()) ?? null;
      } catch {
        return null;
      }
    },
    onStateChange: (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
  };
}

/** Test/diagnostic helper: build a view from a raw record without going through a queue. */
export { toView };
