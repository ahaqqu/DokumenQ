//! Public API of the offline sync engine — docs/OFFLINE-SYNC.md §3.
//!
//! `createOfflineQueue({ authorizer, ownerKey, storage?, clock?, logger?,
//! hooks?, config, providers? })` wires the injected boundaries (§2.1
//! Authorizer, §3 storage/clock/logger, §7.1 coordination providers) to the
//! engine (state machine, §5.2), the queue (persistence, §4), the retention
//! rules (§8), and the sync triggers (§5.4).
//!
//! §2 boundary, restated: this package NEVER holds app tokens, never calls
//! `POST /v1/authorize` itself, and never persists credentials, tokens,
//! headers, or pre-signed URLs. Config keys carrying credential-shaped names
//! fail loudly at construction (§2) — see config.ts.
//!
//! E2 (§5.4/§7.1): sync triggers (Background Sync behind feature detection,
//! plus the MANDATORY sync-on-open and sync-on-reconnect fallbacks and the
//! cooldown-gated visibility trigger — §5.4/§5.5), multi-tab leader election
//! with per-item claims (§7.1), the BroadcastChannel state mirror, the SW
//! wake intake (§7.1 — the SW wakes a client; the leader does the work), and
//! the dispose/stand-down lifecycle (§7). The core engine stays
//! host-agnostic: every browser-API touchpoint enters through an injectable
//! provider seam.
//!
//! The host consumes this package as a version-pinned SOURCE dependency (a
//! git dependency at an immutable SHA; this repo is private, no registry, §3).
//! E3 (§9/§13) adds the load-time migration registry (version.ts), the host
//! integration guide (README.md), and the API.md contract cross-reference.

import { OfflineEngine, toView } from "./engine.ts";
import { defaultClock, defaultLogger, resolveConfig } from "./config.ts";
import { createIndexedDbStorage, createMemoryStorage } from "./queue.ts";
import {
  attachServiceWorkerWake,
  createBackgroundSyncTrigger,
  createDefaultBackgroundSyncProvider,
  createDefaultConnectivityProvider,
  createDefaultVisibilityProvider,
  createVisibilityTrigger,
} from "./triggers.ts";
import type { ServiceWorkerWakeSource } from "./triggers.ts";
import {
  coordinationDbNameFor,
  createDefaultBroadcastProvider,
  createDefaultLockProvider,
  createIndexedDbCoordinationStorage,
  itemLockName,
  mirrorChannelFor,
  resolveMultiTabCoordinator,
  MIRROR_CHANNEL_PREFIX,
  SYNC_LOCK_NAME,
} from "./multitab.ts";
import { isAllowedMime, MEDIA_ALLOWLIST, normalizeMime, sanitizeFilename } from "./upload.ts";
import {
  IDB_DB_NAME,
  IDB_STORE_NAME,
  MIGRATIONS,
  PROTOCOL_VERSION,
  migrateRecord,
} from "./version.ts";
import type { MigrationStep } from "./version.ts";
import { QueueDisposedError, IdentityMismatchError } from "./types.ts";
import type {
  Authorizer,
  BackgroundSyncProvider,
  BroadcastProvider,
  Clock,
  ConnectivityProvider,
  CoordinationStorage,
  EnqueueInput,
  LockProvider,
  Logger,
  OfflineQueue,
  OfflineQueueHooks,
  QueueStorage,
  StateChange,
  VisibilityProvider,
  WakeupScheduler,
} from "./types.ts";
import type { OfflineQueueConfig } from "./config.ts";

export type {
  Authorizer,
  AuthorizeOp,
  BackgroundSyncProvider,
  BroadcastProvider,
  ClaimRecord,
  Clock,
  ConnectivityProvider,
  CoordinationStorage,
  EnqueueInput,
  FailureClass,
  FailureCode,
  LockProvider,
  Logger,
  MirrorMessage,
  MultiTabMode,
  OfflineQueue,
  OfflineQueueHooks,
  QueueFailure,
  QueueItem,
  QueueItemView,
  QueueStatus,
  QueueStorage,
  StateChange,
  VisibilityProvider,
  WakeupScheduler,
} from "./types.ts";
export type { OfflineQueueConfig } from "./config.ts";
export type { ServiceWorkerWakeSource } from "./triggers.ts";
export type { MigrationStep } from "./version.ts";

export { QueueDisposedError, IdentityMismatchError };
export { createIndexedDbStorage, createMemoryStorage, createIndexedDbCoordinationStorage };
export {
  coordinationDbNameFor,
  createDefaultLockProvider,
  createDefaultBroadcastProvider,
  mirrorChannelFor,
  SYNC_LOCK_NAME,
  itemLockName,
  MIRROR_CHANNEL_PREFIX,
};
export { isAllowedMime, MEDIA_ALLOWLIST, normalizeMime, sanitizeFilename };
export { IDB_DB_NAME, IDB_STORE_NAME, MIGRATIONS, PROTOCOL_VERSION, migrateRecord };
export { attachServiceWorkerWake };

/**
 * E2 (§7.1/§3) — injectable browser-API seams. Every entry means:
 * - `undefined` → the default implementation (feature-detected at
 *   construction; a missing capability degrades per §7.1: Web Locks →
 *   writerEpoch/heartbeat fallback → surfaced single-tab mode),
 * - an implementation (hosts/tests inject fakes or their own glue),
 * - `null` → explicitly disabled (e.g. `broadcast: null` for a queue that
 *   must never mirror; `locks: null` forces the §7.1 fallback path).
 */
export interface OfflineQueueProviders {
  /** §7.1 — Web Locks. Default: `navigator.locks` when available. */
  locks?: LockProvider | null;
  /** §7.1 — the state mirror. Default: `BroadcastChannel('dokumenq-offline')` when available. */
  broadcast?: BroadcastProvider | null;
  /**
   * §7.1 fallback — writerEpoch claim storage. Default (when auto-created,
   * i.e. Web Locks are unavailable): a dedicated IndexedDB database scoped to
   * the queue's storage identity — `coordinationDbNameFor(storage.storageId)`
   * (R531-B4) — so same-origin queues over different storages never share a
   * writer claim. Inject `createIndexedDbCoordinationStorage('dokumenq-offline-coord')`
   * for the legacy deliberately-shared claim (README §7).
   */
  coordination?: CoordinationStorage | null;
  /** §5.4 — Background Sync registration. Default: feature-detected `navigator.serviceWorker`. */
  backgroundSync?: BackgroundSyncProvider | null;
  /** §5.4 — connectivity hints. Default: `window online` + the no-CORS healthz probe (§5.4). */
  connectivity?: ConnectivityProvider | null;
  /** §5.5 — visibility surface (cooldown from config.triggers.visibilityCooldownMs). Default: `document.visibilitychange`. */
  visibility?: VisibilityProvider | null;
  /** §7.1 — the page-side SW wake intake source. Default: `navigator.serviceWorker`. */
  serviceWorkerWake?: ServiceWorkerWakeSource | null;
  /** §5.5 — wakeup scheduling seam. Default: one timer on the injected clock at the earliest pending retry. */
  wakeup?: WakeupScheduler;
}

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
  /** §3 — `{ baseUrl, maxUploadBytes, maxAttempts?, backoff?, concurrency?, triggers? }`; credential-shaped keys throw (§2). */
  config: OfflineQueueConfig;
  /** Test seam: fetch implementation (defaults to global fetch). */
  fetchImpl?: typeof fetch;
  /**
   * Test seam (E3, §9): migration-registry override. Hosts leave this unset —
   * the default registry is the engine's own `MIGRATIONS` and is versioned
   * with the engine that owns the steps; a host-supplied registry would
   * rewrite records with steps the engine was never shipped with.
   */
  migrations?: Readonly<Record<number, MigrationStep>>;
  /** E2 (§7.1/§5.4) — injectable browser-API seams; `undefined` = feature-detected default, `null` = disabled. */
  providers?: OfflineQueueProviders;
}

/**
 * Construct the offline queue (§3). Loads existing records from storage,
 * applies the §9 unknown-version refusal and crash recovery, resolves the
 * §7.1 coordination stack, and installs the §5.4 triggers (sync-on-open,
 * sync-on-reconnect, cooldown-gated visibility, Background Sync
 * registration on enqueue/retry, the SW wake intake). Async because storage
 * opens here.
 *
 * The sync-on-open trigger fires a detached drain — creation never blocks
 * on the network (§5.4). `dispose()` (§7) removes every trigger.
 */
export async function createOfflineQueue(
  options: CreateOfflineQueueOptions,
): Promise<OfflineQueue> {
  if (
    typeof options.authorizer !== "function" &&
    // Existence check only: nothing is invoked here, so no `this` is ever lost
    // — the engine always calls `authorizer.authorize(op)` through the object.
    // oxlint-disable-next-line typescript/unbound-method
    (options.authorizer?.authorize ?? null) === null
  ) {
    throw new TypeError("createOfflineQueue: authorizer is required (§2.1)");
  }
  if (typeof options.ownerKey !== "string" || options.ownerKey.trim().length === 0) {
    throw new TypeError("createOfflineQueue: ownerKey must be a non-empty string (§7.2, OQ-2)");
  }
  const config = resolveConfig(options.config);
  const storage = options.storage ?? createIndexedDbStorage();
  const clock = options.clock ?? defaultClock;
  const logger = options.logger ?? defaultLogger;
  const providers = options.providers ?? {};

  // E2 (§7.1) — resolve the coordination stack in preference order. Explicit
  // `null` entries skip a layer (e.g. `locks: null` forces the fallback path).
  const locks = providers.locks === undefined ? createDefaultLockProvider() : providers.locks;
  const coordination =
    providers.coordination === undefined
      ? locks === null
        ? // R531-B4 — the auto-created coordination store is scoped to the
          // storage identity (mirroring the mirror channel, E2-B3): two
          // same-origin queues over different storages never share a writer
          // claim row, so neither starves the other. A deliberately shared
          // claim stays reachable by injecting
          // `createIndexedDbCoordinationStorage('dokumenq-offline-coord')`.
          createIndexedDbCoordinationStorage(coordinationDbNameFor(storage.storageId))
        : null
      : providers.coordination;
  // E2-B3 — the default mirror channel is scoped to the storage identity, so
  // same-origin queues over different storages never cross-adopt records.
  const broadcast =
    providers.broadcast === undefined
      ? createDefaultBroadcastProvider(mirrorChannelFor(storage.storageId))
      : providers.broadcast;
  const coordinator = await resolveMultiTabCoordinator(locks, coordination, clock, logger);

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
    migrations: options.migrations,
    coordination: coordinator,
    broadcast,
    wakeup:
      providers.wakeup ??
      ({
        schedule: (delayMs, fire) => {
          const handle = clock.setTimeout(() => fire(), delayMs);
          return () => clock.clearTimeout(handle);
        },
      } satisfies WakeupScheduler),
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

  const triggerDisposers: Array<() => void> = [];

  /** The public queue surface; triggers below re-enter through it (§7.1: sync() is the single drain entry). */
  const queue: OfflineQueue = {
    enqueue: async (input: EnqueueInput) => {
      const view = await engine.enqueue(input);
      scheduleBackgroundSync(); // §5.4 — work exists; register BG Sync (fail-silent)
      return view;
    },
    items: () => engine.items(),
    retry: async (id, retryOptions) => {
      const result = await engine.retry(id, retryOptions);
      if (result.accepted) scheduleBackgroundSync();
      return result;
    },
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
    dispose: async () => {
      for (const dispose of triggerDisposers) dispose();
      await engine.dispose();
    },
    status: () => engine.status(),
  };

  // E2 (§5.4) — trigger installation. Every trigger only re-enters sync();
  // the §7.1 leader gate decides who acts. All are removed by dispose().
  const scheduleBackgroundSync = createBackgroundSyncTrigger(
    providers.backgroundSync === undefined
      ? createDefaultBackgroundSyncProvider(clock, logger)
      : providers.backgroundSync,
    logger,
  );

  if (config.triggers.syncOnOpen) {
    // §5.4 — mandatory fallback: drain once when the queue opens (detached —
    // creation never blocks on the network).
    void queue.sync();
  }
  if (config.triggers.syncOnReconnect) {
    const connectivity =
      providers.connectivity === undefined
        ? createDefaultConnectivityProvider(config.baseUrl, clock, logger)
        : providers.connectivity;
    if (connectivity !== null) {
      triggerDisposers.push(connectivity.onReachable(() => void queue.sync()));
    }
  }
  if (config.triggers.visibilityCooldownMs > 0) {
    const visibility =
      providers.visibility === undefined
        ? createDefaultVisibilityProvider(logger)
        : providers.visibility;
    if (visibility !== null) {
      // §5.5 — no thundering herd on visibility change: per-origin cooldown.
      const onVisible = createVisibilityTrigger(
        visibility,
        config.triggers.visibilityCooldownMs,
        clock,
      );
      triggerDisposers.push(onVisible(() => void queue.sync()));
    }
  }
  // §7.1 SW wake rule, page side: the host's SW glue posts the wake message;
  // this intake re-enters sync(). `providers.serviceWorkerWake: null` opts out.
  if (providers.serviceWorkerWake !== null) {
    triggerDisposers.push(attachServiceWorkerWake(queue, providers.serviceWorkerWake ?? undefined));
  }

  return queue;
}

/** Test/diagnostic helper: build a view from a raw record without going through a queue. */
export { toView };
