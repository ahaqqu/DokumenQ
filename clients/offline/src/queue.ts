//! Queue persistence (docs/OFFLINE-SYNC.md §3 `queue.ts`, §4).
//!
//! - `createIndexedDbStorage` — the default backend. Opens the DB WITHOUT a
//!   version argument (§9: the engine accepts whatever the browser has) and
//!   creates the single `dokumenq-offline-v1` object store on first creation.
//!   `localStorage` is never used — files do not belong there (§4).
//! - `createMemoryStorage` — a reference/volatile backend (tests, hosts that
//!   already own durable storage and wrap it). Same `QueueStorage` contract.
//!
//! Both backends store full `QueueItem`s keyed by `id`. The storage layer has
//! no opinion on the state machine; blob presence rides in the record.

import { IDB_DB_NAME, IDB_STORE_NAME } from "./version.ts";
import type { QueueItem, QueueStorage } from "./types.ts";

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

function transactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onabort = () =>
      reject(transaction.error ?? new Error("IndexedDB transaction aborted"));
    transaction.onerror = () =>
      reject(transaction.error ?? new Error("IndexedDB transaction failed"));
  });
}

export class StorageOpenError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "StorageOpenError";
    if (cause !== undefined) this.cause = cause;
  }
}

/** §3 — default IndexedDB backend. One DB per origin; DB and store names are fixed constants (§4). */
export function createIndexedDbStorage(dbName: string = IDB_DB_NAME): QueueStorage {
  let db: IDBDatabase | null = null;

  return {
    async open(): Promise<void> {
      if (db) return;
      // §9 — open(name) with NO version argument: never a VersionError, and
      // onupgradeneeded fires only on first creation (oldVersion === 0).
      let request: IDBOpenDBRequest;
      try {
        request = indexedDB.open(dbName);
      } catch (cause) {
        throw new StorageOpenError("indexedDB is unavailable", cause);
      }
      request.onupgradeneeded = () => {
        // First creation only. Record-level schema lives in each item's
        // protocolVersion (§9) — the store itself is created once.
        request.result.createObjectStore(IDB_STORE_NAME, { keyPath: "id" });
      };
      db = await new Promise<IDBDatabase>((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () =>
          reject(new StorageOpenError("failed to open indexedDB", request.error));
        request.onblocked = () =>
          reject(new StorageOpenError("indexedDB open blocked by another connection"));
      });
      if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
        db.close();
        db = null;
        // An existing DB created by a foreign schema without our store: not
        // upgradable without a version bump (§9 forbids opening with a
        // version), so fail loudly rather than silently recreate.
        throw new StorageOpenError(`indexedDB database exists without the ${IDB_STORE_NAME} store`);
      }
      // §4 — best-effort durability hint; neither this nor estimate() is a
      // storage guarantee (retention is explicit, §8).
      try {
        void navigator?.storage?.persist?.();
      } catch {
        // Non-fatal: hint only.
      }
    },

    async loadAll(): Promise<QueueItem[]> {
      if (!db) throw new StorageOpenError("storage not open");
      const tx = db.transaction(IDB_STORE_NAME, "readonly");
      const records = await requestToPromise(
        tx.objectStore(IDB_STORE_NAME).getAll() as IDBRequest<QueueItem[]>,
      );
      await transactionDone(tx);
      return records;
    },

    async put(item: QueueItem): Promise<void> {
      if (!db) throw new StorageOpenError("storage not open");
      const tx = db.transaction(IDB_STORE_NAME, "readwrite");
      tx.objectStore(IDB_STORE_NAME).put(item);
      await transactionDone(tx);
    },

    async delete(id: string): Promise<void> {
      if (!db) throw new StorageOpenError("storage not open");
      const tx = db.transaction(IDB_STORE_NAME, "readwrite");
      tx.objectStore(IDB_STORE_NAME).delete(id);
      await transactionDone(tx);
    },

    async close(): Promise<void> {
      db?.close();
      db = null;
    },
    // E2-B3 — the database name scopes the default mirror channel: queues
    // over different databases never cross-adopt.
    storageId: dbName,
  };
}

let memoryStorageSeq = 0;

/** §3 — volatile in-memory backend: reference implementation and test seam. */
export function createMemoryStorage(): QueueStorage & { size(): number } {
  const records = new Map<string, QueueItem>();
  let opened = false;
  const storageId = `memory-${++memoryStorageSeq}`;

  return {
    async open(): Promise<void> {
      opened = true;
    },
    async loadAll(): Promise<QueueItem[]> {
      if (!opened) throw new StorageOpenError("storage not open");
      return [...records.values()];
    },
    async put(item: QueueItem): Promise<void> {
      if (!opened) throw new StorageOpenError("storage not open");
      records.set(item.id, item);
    },
    async delete(id: string): Promise<void> {
      if (!opened) throw new StorageOpenError("storage not open");
      records.delete(id);
    },
    async close(): Promise<void> {
      records.clear();
      opened = false;
    },
    size(): number {
      return records.size;
    },
    // E2-B3 — per-instance identity: two memory storages are two distinct
    // queues and must never share a coordination scope.
    storageId,
  };
}
