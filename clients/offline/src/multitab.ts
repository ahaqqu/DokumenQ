//! Multi-tab coordination (docs/OFFLINE-SYNC.md §7.1): leader election, the
//! per-item claim, the no-Web-Locks fallback, and the BroadcastChannel
//! mirror.
//!
//! §7.1 rules implemented here, in order of preference:
//!
//! 1. **Web Locks** — one exclusive lock named per origin
//!    (`dokumenq-offline-sync`) acquired only for a **drain pass** (never
//!    held idle), plus the short per-item claim `dokumenq-offline-item-<id>`
//!    around each actual attempt so a crashed leader cannot strand an item
//!    and a new leader can take over between items. Leadership is therefore
//!    not a persistent identity: it is "whoever holds the sync lock for the
//!    current pass", re-decided on every pass. The lock is browser-enforced,
//!    so exclusivity holds even across a crashed or frozen tab.
//! 2. **No Web Locks** (`navigator.locks` missing): a compare-and-set
//!    `writerEpoch` + heartbeat claim in IndexedDB (its own small database —
//!    never the queue item store, §9 forbids schema churn there). The claim
//!    lapses when its heartbeat goes stale, so a crashed leader is replaced.
//!    Known limitation, disclosed: a background-throttled leader whose
//!    heartbeat stalls past the staleness window can be briefly overlapped by
//!    the next claimant; the Web Locks path has no such window.
//! 3. **No heartbeat either** (coordination storage unavailable): multi-tab
//!    sync is disabled and SURFACED as `single-tab` mode (§7.1) rather than
//!    pretending to coordinate — every tab then acts on its own queue
//!    instance; the host sees the mode via `status().multiTab` and the
//!    logger.
//!
//! The mirror (§7.1) is BroadcastChannel-based and does **mirroring only —
//! it never elects**: the leader posts every state change it makes, and a
//! follower applies what it receives to its in-memory view (and kicks the
//! drain when the mirrored record is due). Followers never drain on their
//! own — their `sync()` attempts stand down against the leader's lock/claim.
//!
//! §2 boundary note: nothing here touches the network or credentials — this
//! module is same-origin coordination of records the tab already holds.

import type {
  BroadcastProvider,
  ClaimRecord,
  Clock,
  CoordinationStorage,
  LockProvider,
  Logger,
  MirrorMessage,
  MultiTabCoordinator,
  MultiTabMode,
  QueueItem,
} from "./types.ts";

/** §7.1 — the per-origin sync lock / coordination key name. */
export const SYNC_LOCK_NAME = "dokumenq-offline-sync";

/** §7.1 — the short per-item claim lock name pattern. */
export function itemLockName(id: string): string {
  return `dokumenq-offline-item-${id}`;
}

/**
 * §7.1 — the BroadcastChannel name PREFIX for the state mirror. The full
 * channel is scoped to the queue's storage identity (E2-B3): same-origin
 * queues over DIFFERENT storages never cross-adopt each other's records.
 */
export const MIRROR_CHANNEL_PREFIX = "dokumenq-offline";

/** E2-B3 — the mirror channel for a storage identity (absent → shared 'default' scope). */
export function mirrorChannelFor(storageId?: string): string {
  return `${MIRROR_CHANNEL_PREFIX}:${storageId ?? "default"}`;
}

// --------------------------------------------------------------- Web Locks

/**
 * Default Web Locks implementation (§7.1): `navigator.locks.request` with
 * `ifAvailable: true` — a contended lock resolves false WITHOUT running the
 * body, which is exactly the §7.1 follower stand-down (a follower never
 * queues behind the leader's pass; its next wakeup retries instead).
 */
export function createDefaultLockProvider(): LockProvider | null {
  const locks = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks;
  if (!locks || typeof locks.request !== "function") return null;
  return {
    tryRun(name, body) {
      return new Promise<boolean>((resolve, reject) => {
        let granted = false;
        void locks
          .request(name, { mode: "exclusive", ifAvailable: true }, async (lock) => {
            if (lock === null) return; // held elsewhere — stand down
            granted = true;
            await body();
          })
          .then(
            () => resolve(granted),
            (cause) => reject(cause instanceof Error ? cause : new Error(String(cause))),
          );
      });
    },
  };
}

// -------------------------------------------------------- Broadcast mirror

/** Validate an incoming structured-clone payload before it may touch state. */
export function parseMirrorMessage(data: unknown): MirrorMessage | null {
  if (data === null || typeof data !== "object") return null;
  const msg = data as Record<string, unknown>;
  if (msg["v"] !== 1) return null;
  const item = msg["item"];
  switch (msg["type"]) {
    case "record":
      if (!isRecordLike(item)) return null;
      return { v: 1, type: "record", item: item as QueueItem };
    case "discarded":
      return typeof msg["id"] === "string" && msg["id"].length > 0
        ? { v: 1, type: "discarded", id: msg["id"] }
        : null;
    case "cleared":
      return { v: 1, type: "cleared" };
    default:
      return null;
  }
}

function isRecordLike(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return (
    typeof item["id"] === "string" &&
    typeof item["state"] === "string" &&
    typeof item["protocolVersion"] === "number"
  );
}

/**
 * Default BroadcastChannel implementation (§7.1): one channel per origin,
 * mirroring only — the poster never receives its own message (platform
 * guarantee), which is what keeps mirror application from looping.
 */
export function createDefaultBroadcastProvider(
  channelName: string = mirrorChannelFor(),
): BroadcastProvider | null {
  if (typeof BroadcastChannel !== "function") return null;
  const channel = new BroadcastChannel(channelName);
  return {
    post(message) {
      try {
        channel.postMessage(message);
      } catch {
        // A structured-clone failure (exotic record content) must never break
        // the state machine — mirroring is best-effort (§7.1).
      }
    },
    subscribe(handler) {
      const listener = (event: MessageEvent): void => {
        const parsed = parseMirrorMessage(event.data);
        if (parsed !== null) handler(parsed);
      };
      channel.addEventListener("message", listener);
      return () => channel.removeEventListener("message", listener);
    },
  };
}

// ------------------------------------------------- Coordination storage (§7.1 fallback)

/** Coordination database (own DB — the item store's schema is untouchable, §9). */
const COORD_DB_NAME = "dokumenq-offline-coord";
const COORD_STORE_NAME = "claims";

/**
 * R531-B4 — the coordination database name for a storage identity (absent →
 * shared 'default' scope). Mirrors `mirrorChannelFor` (E2-B3): same-origin
 * queues over DIFFERENT storages never share a writer claim row, so neither
 * can stand the other down (epoch starvation). `createOfflineQueue` wires the
 * auto-created coordination store with this name; constructing
 * `createIndexedDbCoordinationStorage` DIRECTLY defaults to the legacy shared
 * name `dokumenq-offline-coord` — the explicit-override path for a
 * deliberately shared multi-queue claim (README §7).
 */
export function coordinationDbNameFor(storageId?: string): string {
  return `${COORD_DB_NAME}:${storageId ?? "default"}`;
}

/**
 * Default coordination backend for the no-Web-Locks fallback: a dedicated
 * IndexedDB database holding the `writerEpoch` claim. Opened without a
 * version argument (§9 discipline). Every operation is one transaction, so
 * the CAS is atomic per origin. The `dbName` default is the legacy SHARED
 * name — the engine's auto-created default instead scopes per storage
 * identity via `coordinationDbNameFor` (R531-B4).
 */
export function createIndexedDbCoordinationStorage(
  dbName: string = COORD_DB_NAME,
): CoordinationStorage {
  let db: IDBDatabase | null = null;

  function tx(mode: IDBTransactionMode): IDBObjectStore {
    if (!db) throw new Error("coordination storage not open");
    return db.transaction(COORD_STORE_NAME, mode).objectStore(COORD_STORE_NAME);
  }

  function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error ?? new Error("coordination request failed"));
    });
  }

  function transactionDone(transaction: IDBTransaction): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve();
      transaction.onabort = () =>
        reject(transaction.error ?? new Error("coordination transaction aborted"));
      transaction.onerror = () =>
        reject(transaction.error ?? new Error("coordination transaction failed"));
    });
  }

  return {
    async open(): Promise<void> {
      if (db) return;
      const request = indexedDB.open(dbName);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(COORD_STORE_NAME, { keyPath: "key" });
      };
      db = await new Promise<IDBDatabase>((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () =>
          reject(request.error ?? new Error("failed to open coordination db"));
        request.onblocked = () => reject(new Error("coordination db open blocked"));
      });
    },
    async get(key): Promise<ClaimRecord | null> {
      const store = tx("readonly");
      const row = await requestToPromise(
        store.get(key) as IDBRequest<({ key: string } & ClaimRecord) | undefined>,
      );
      await transactionDone(store.transaction!);
      return row === undefined
        ? null
        : { epoch: row.epoch, holder: row.holder, heartbeatAt: row.heartbeatAt };
    },
    async compareAndSet(key, expectedEpoch, next): Promise<boolean> {
      const store = tx("readwrite");
      const current = await requestToPromise(
        store.get(key) as IDBRequest<({ key: string } & ClaimRecord) | undefined>,
      );
      const currentEpoch = current === undefined ? null : current.epoch;
      if (currentEpoch !== expectedEpoch) {
        await transactionDone(store.transaction!);
        return false;
      }
      store.put({ key, ...next });
      await transactionDone(store.transaction!);
      return true;
    },
    async removeIfHolder(key, holder): Promise<void> {
      const store = tx("readwrite");
      const current = await requestToPromise(
        store.get(key) as IDBRequest<({ key: string } & ClaimRecord) | undefined>,
      );
      if (current !== undefined && current.holder === holder) {
        store.delete(key);
      }
      await transactionDone(store.transaction!);
    },
    async close(): Promise<void> {
      db?.close();
      db = null;
    },
  };
}

// ------------------------------------------------------------- Coordinator

const CLAIM_KEY = "writer";
/** Heartbeat cadence for the epoch claim (well under the staleness window). */
const HEARTBEAT_MS = 5_000;
/** A claim older than this lapses and may be claimed by another tab. */
const STALE_MS = 20_000;

export function instanceId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** §7.1 primary path: the browser enforces exclusivity, so leadership is exactly "holding the sync lock for this pass". */
export function createLocksCoordinator(locks: LockProvider): MultiTabCoordinator {
  return {
    mode: "web-locks",
    runExclusively(body) {
      return locks.tryRun(SYNC_LOCK_NAME, body);
    },
    claimItem(id, body) {
      return locks.tryRun(itemLockName(id), body);
    },
    stillLeading() {
      // Within runExclusively the browser guarantees the lock; there is no
      // async steal to detect between items.
      return true;
    },
    async release() {
      // Locks are released by the platform when each request callback
      // settles; nothing persistent to clear (§7.1: the lock is acquired
      // only for a drain pass, never held idle).
    },
  };
}

/**
 * §7.1 fallback: compare-and-set `writerEpoch` + heartbeat claim (no
 * navigator.locks). Leadership persists across passes while the heartbeat
 * is fresh, lapses on staleness (crash/freeze), and is re-established by
 * the next claimant's CAS.
 */
export class EpochCoordinator implements MultiTabCoordinator {
  readonly mode: MultiTabMode = "epoch";
  private readonly storage: CoordinationStorage;
  private readonly clock: Clock;
  private readonly logger: Logger;
  private readonly holderId = instanceId();
  private claimed = false;
  private lost = false;
  private epoch = 0;
  private heartbeatHandle: unknown = null;

  constructor(storage: CoordinationStorage, clock: Clock, logger: Logger) {
    this.storage = storage;
    this.clock = clock;
    this.logger = logger;
  }

  async open(): Promise<void> {
    await this.storage.open();
  }

  async runExclusively(body: () => Promise<void>): Promise<boolean> {
    if (!(await this.ensureClaim())) return false;
    await body();
    // The heartbeat deliberately KEEPS RUNNING across passes while the claim
    // persists (backoff pending, §7 drain-vs-idle): the engine releases the
    // claim via release() when nothing is pending, and dispose() releases on
    // stand-down. Stopping here would let a live leader's claim lapse and
    // hand over unnecessarily.
    return true;
  }

  async claimItem(_id: string, body: () => Promise<void>): Promise<boolean> {
    // No per-item primitive without Web Locks: the writerEpoch claim is the
    // whole guarantee (§7.1 defines per-item claims for the Web Locks path;
    // a crashed epoch leader is replaced by staleness instead).
    await body();
    return true;
  }

  stillLeading(): boolean {
    return this.claimed && !this.lost;
  }

  /** §7 stand-down — drop the claim (only ever clears THIS holder's row). */
  async release(): Promise<void> {
    this.stopHeartbeat();
    this.claimed = false;
    this.lost = false;
    try {
      await this.storage.removeIfHolder(CLAIM_KEY, this.holderId);
    } catch {
      // Storage already closed (dispose ordering) — nothing to release.
    }
  }

  private isStale(record: ClaimRecord, now: number): boolean {
    return now - record.heartbeatAt > STALE_MS;
  }

  /** Claim or re-assert leadership; false when a live claim holds the origin. */
  private async ensureClaim(): Promise<boolean> {
    if (this.claimed && !this.lost) return true;
    let record: ClaimRecord | null = null;
    try {
      record = await this.storage.get(CLAIM_KEY);
    } catch (err) {
      this.logger.warn("multitab.claim-unreadable", {
        error: err instanceof Error ? err.message : String(err),
      });
      return false;
    }
    const now = this.clock.now();
    if (
      record !== null &&
      record.holder === this.holderId &&
      !this.isStale(record, now) &&
      !this.lost
    ) {
      // Re-assert an existing claim of ours (e.g. after a between-passes gap).
      this.claimed = true;
      this.epoch = record.epoch;
      this.armHeartbeat();
      return true;
    }
    if (record !== null && !this.isStale(record, now)) return false; // another live leader — stand down
    const next: ClaimRecord = {
      epoch: (record?.epoch ?? 0) + 1,
      holder: this.holderId,
      heartbeatAt: now,
    };
    let won = false;
    try {
      won = await this.storage.compareAndSet(CLAIM_KEY, record?.epoch ?? null, next);
    } catch (err) {
      this.logger.warn("multitab.claim-failed", {
        error: err instanceof Error ? err.message : String(err),
      });
      return false;
    }
    if (!won) return false;
    this.claimed = true;
    this.lost = false;
    this.epoch = next.epoch;
    this.armHeartbeat();
    this.logger.debug("multitab.claimed", { mode: this.mode, epoch: next.epoch });
    return true;
  }

  /** Keep the claim alive while it may still be needed (drain or pending backoff, §7 drain-vs-idle). */
  private armHeartbeat(): void {
    if (this.heartbeatHandle !== null) return;
    const beat = (): void => {
      this.heartbeatHandle = null;
      if (!this.claimed || this.lost) return;
      void this.beat();
    };
    this.heartbeatHandle = this.clock.setTimeout(beat, HEARTBEAT_MS);
  }

  private async beat(): Promise<void> {
    try {
      const record = await this.storage.get(CLAIM_KEY);
      if (record === null || record.holder !== this.holderId || record.epoch !== this.epoch) {
        // Stolen while our heartbeat stalled (throttled background tab): the
        // new claimant leads; we stand down at the next pass boundary.
        this.lost = true;
        this.claimed = false;
        this.logger.info("multitab.claim-lost", { mode: this.mode });
        return;
      }
      await this.storage.compareAndSet(CLAIM_KEY, record.epoch, {
        ...record,
        heartbeatAt: this.clock.now(),
      });
    } catch (err) {
      this.logger.warn("multitab.heartbeat-failed", {
        error: err instanceof Error ? err.message : String(err),
      });
    }
    if (this.claimed && !this.lost) this.armHeartbeat();
  }

  private stopHeartbeat(): void {
    if (this.heartbeatHandle !== null) {
      this.clock.clearTimeout(this.heartbeatHandle);
      this.heartbeatHandle = null;
    }
  }
}

/** §7.1 last resort — coordination could not be established; surfaced, not silent. */
export function createSingleTabCoordinator(logger: Logger): MultiTabCoordinator {
  logger.warn("multitab.single-tab", {
    detail:
      "neither navigator.locks nor a coordination store is available; multi-tab sync is disabled " +
      "and every tab acts on its own queue instance (docs/OFFLINE-SYNC.md §7.1)",
  });
  return {
    mode: "single-tab",
    async runExclusively(body) {
      await body();
      return true;
    },
    async claimItem(_id, body) {
      await body();
      return true;
    },
    stillLeading() {
      return true;
    },
    async release() {},
  };
}

/**
 * Resolve the coordination stack (§7.1 preference order): Web Locks →
 * epoch/heartbeat fallback → surfaced single-tab mode.
 */
export async function resolveMultiTabCoordinator(
  locks: LockProvider | null,
  coordination: CoordinationStorage | null,
  clock: Clock,
  logger: Logger,
): Promise<MultiTabCoordinator> {
  if (locks !== null) return createLocksCoordinator(locks);
  if (coordination !== null) {
    const coordinator = new EpochCoordinator(coordination, clock, logger);
    try {
      await coordinator.open();
    } catch (err) {
      logger.warn("multitab.coordination-unavailable", {
        error: err instanceof Error ? err.message : String(err),
      });
      return createSingleTabCoordinator(logger);
    }
    return coordinator;
  }
  return createSingleTabCoordinator(logger);
}
