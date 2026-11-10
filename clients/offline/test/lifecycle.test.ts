// Lifecycle + E1-residue tests (docs/OFFLINE-SYNC.md §7; E1 review residues
// B2 + the phantom-event one-liner from the #28 delta review):
//
// - E1-B2 (dispose/close surface): dispose() = wakeup timer cleared + leader
//   stand-down (claim released) + the drain-idle signal + storage.close();
//   post-dispose calls are safe (mutations reject with QueueDisposedError,
//   triggers/reads go inert) and can never write back or emit.
// - Phantom-event residue: a discard landing DURING an await (onCommitted or
//   a persistence write) must not emit a phantom transition/log for the
//   deleted id — the ownership stand-down now covers the event surface too.
import { describe, expect, it } from "vite-plus/test";

import { createOfflineQueue, QueueDisposedError } from "../src/index.ts";
import { createMemoryStorage } from "../src/queue.ts";
import { SYNC_LOCK_NAME, itemLockName } from "../src/multitab.ts";
import {
  FakeClock,
  FakeCoordinationStorage,
  FakeLockProvider,
  FetchMock,
  RecordingLogger,
  StubAuthorizer,
  BASE,
  makeBlob,
  settle,
  success201,
  testQueue,
} from "./helpers.ts";
import type { OfflineQueueHooks, QueueItem, QueueItemView, QueueStorage } from "../src/types.ts";

const OFF = { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 };

/**
 * A QueueStorage wrapper whose Nth `put` CALLS THROUGH immediately but whose
 * COMPLETION is held until released — the IndexedDB-faithful shape (the
 * write transaction is issued at call time, so a concurrent delete wins by
 * store order) while making the persist→emit await window observable.
 */
function storageGatedAtPut(inner: QueueStorage, holdAtCall: number) {
  let putCalls = 0;
  let release: (() => void) | null = null;
  const storage: QueueStorage = {
    open: () => inner.open(),
    loadAll: () => inner.loadAll(),
    put: async (item: QueueItem) => {
      putCalls++;
      const write = inner.put(item); // issued at call time (transaction order preserved)
      if (putCalls === holdAtCall) {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }
      await write;
    },
    delete: (id: string) => inner.delete(id),
    close: () => inner.close(),
  };
  return {
    storage,
    release: () => {
      release?.();
      release = null;
    },
  };
}

describe("dispose — the E1-B2 lifecycle surface (§7)", () => {
  it("clears the wakeup timer, closes storage, and is idempotent", async () => {
    const t = await testQueue({
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    await t.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(t.clock.pendingCount()).toBeGreaterThanOrEqual(1); // backoff wakeup armed

    await t.queue.dispose();
    expect(t.clock.pendingCount()).toBe(0); // wakeup cleared (E1-B2)
    expect(t.queue.status().disposed).toBe(true);
    await expect(t.storage.loadAll()).rejects.toThrow(/not open/); // storage closed
    await t.queue.dispose(); // idempotent
  });

  it("post-dispose mutations reject with QueueDisposedError; reads and sync() stay safe", async () => {
    const t = await testQueue();
    await t.queue.dispose();

    await expect(
      t.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" }),
    ).rejects.toThrow(QueueDisposedError);
    await expect(t.queue.retry("nope")).rejects.toThrow(QueueDisposedError);
    await expect(t.queue.discard("nope")).rejects.toThrow(QueueDisposedError);
    await expect(t.queue.clear()).rejects.toThrow(QueueDisposedError);
    await expect(t.queue.prune()).rejects.toThrow(QueueDisposedError);
    await expect(t.queue.sync()).resolves.toBeUndefined(); // inert trigger entry
    t.queue.suspend("x"); // no-op
    t.queue.resume(); // no-op
    expect((await t.queue.items()).length).toBe(0); // read answers from memory
    expect(t.queue.status().disposed).toBe(true);
  });

  it("awaits the drain-idle signal: an in-flight pass settles before storage closes", async () => {
    const storage = createMemoryStorage();
    // Persist order for one attempt: enqueue(1), preparing(2), attempts(3),
    // uploading(4), [PUT], uploaded(5), done(6). Hold #5 — after the PUT —
    // so the pass is observably in flight when dispose() arrives.
    const gate = storageGatedAtPut(storage, 5);
    const fetch = new FetchMock(success201());
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: gate.storage,
      clock: new FakeClock(),
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: OFF },
      providers: { locks: new FakeLockProvider(), broadcast: null },
    });
    await queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(fetch.callCount()).toBe(1); // the PUT is in flight inside the pass

    let disposeSettled = false;
    const disposing = queue.dispose().then(() => {
      disposeSettled = true;
    });
    await settle();
    expect(disposeSettled).toBe(false); // drain-idle: dispose waits for the pass
    gate.release();
    await settle();
    await disposing;
    expect(disposeSettled).toBe(true);
    await expect(storage.loadAll()).rejects.toThrow(/not open/); // closed AFTER the drain settled
    expect(fetch.callCount()).toBe(1); // no further attempts post-dispose
  });

  it("an attempt racing dispose writes nothing back and emits nothing", async () => {
    const t = await testQueue({
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("x"),
      mime: "text/plain",
    });
    await settle();
    const eventsBefore = t.events.length;

    await t.queue.dispose();
    await settle();
    const after = t.events.slice(eventsBefore);
    expect(after.every((e) => e.item.id !== view.id)).toBe(true); // no post-dispose events
    expect(t.queue.status().disposed).toBe(true);
    await expect(t.storage.loadAll()).rejects.toThrow(/not open/);
  });

  it("stands the leader down: the epoch claim is released (§7)", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage,
      clock: new FakeClock(),
      logger: new RecordingLogger(),
      fetchImpl: (async () => {
        throw new TypeError("offline");
      }) as unknown as typeof fetch,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: OFF },
      providers: { locks: null, coordination, broadcast: null },
    });
    await queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(await coordination.get("writer")).not.toBeNull(); // claim held (backoff pending)

    await queue.dispose();
    expect(await coordination.get("writer")).toBeNull(); // leader stood down (§7)
  });

  it("releases the sync lock for the next leader when disposed mid-pass (locks mode)", async () => {
    const held = new Map<string, true>();
    const storage = createMemoryStorage();
    const gate = storageGatedAtPut(storage, 2); // hold the pass inside the item's first state write
    const clock = new FakeClock();
    const queueA = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: gate.storage,
      clock,
      logger: new RecordingLogger(),
      fetchImpl: success201() as unknown as typeof fetch,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: OFF },
      providers: { locks: new FakeLockProvider(held), broadcast: null },
    });
    await queueA.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(held.has(SYNC_LOCK_NAME)).toBe(true); // A mid-pass
    expect(held.has(itemLockName((await queueA.items())[0]!.id))).toBe(true);

    const disposing = queueA.dispose();
    await settle();
    expect(held.has(SYNC_LOCK_NAME)).toBe(true); // still inside the pass — drain-idle pending
    gate.release();
    await settle();
    await disposing;
    expect(held.has(SYNC_LOCK_NAME)).toBe(false); // lock free after stand-down — the next leader may pass
  });
});

describe("E1 residue — phantom events on abandon (§5.2 discard semantics)", () => {
  it("a discard during the onCommitted await emits NO phantom done transition or item.done log", async () => {
    let releaseCommit!: () => void;
    const commitGate = new Promise<void>((resolve) => {
      releaseCommit = resolve;
    });
    const deliveries: string[] = [];
    const hooks: OfflineQueueHooks = {
      onCommitted: async (item: QueueItemView) => {
        deliveries.push(item.id);
        await commitGate;
      },
    };
    const t = await testQueue({ hooks });
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("x"),
      mime: "text/plain",
    });
    await settle();
    expect((await t.queue.items())[0]!.state).toBe("uploaded"); // commit delivery in flight

    const logCallsBefore = t.logger.calls.length;
    expect(await t.queue.discard(view.id)).toBe(true); // the user deletes during the await
    const eventsBefore = t.events.length;

    releaseCommit();
    await settle();
    const newEvents = t.events.slice(eventsBefore);
    expect(newEvents).toHaveLength(0); // no phantom transition for the deleted id (E1 residue fix)
    const doneLogs = t.logger.calls.slice(logCallsBefore).filter((c) => c.message === "item.done");
    expect(doneLogs).toHaveLength(0); // no phantom item.done log
    expect(deliveries).toEqual([view.id]); // exactly one delivery was attempted — and abandoned
    expect(await t.queue.items()).toHaveLength(0);
    expect(await t.storage.loadAll()).toHaveLength(0); // the discard holds (§5.2)
  });

  it("a discard during the uploaded persistence emits NO phantom transition (committed branch)", async () => {
    // Persist sequence for one successful attempt: enqueue(1), preparing(2),
    // attempts(3), uploading(4), uploaded(5). Hold #5 — the uploaded write —
    // and discard while it is in flight.
    const storage = createMemoryStorage();
    const gate = storageGatedAtPut(storage, 5);
    const t = await testQueue({ storage: gate.storage });
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("x"),
      mime: "text/plain",
    });
    await settle();
    expect(t.fetch.callCount()).toBe(1);
    expect((await t.queue.items())[0]!.state).toBe("uploaded"); // held mid-write (the write is issued, its completion pending)

    expect(await t.queue.discard(view.id)).toBe(true);
    const eventsBefore = t.events.length;
    gate.release();
    await settle();

    const newEvents = t.events.slice(eventsBefore);
    expect(newEvents).toHaveLength(0); // the abandoned uploaded transition never surfaced
    expect(await t.queue.items()).toHaveLength(0);
    expect(await t.storage.loadAll()).toHaveLength(0); // the deleted record stays deleted (store order: put then delete)
  });

  it("a discard during a failure persistence emits NO phantom failed transition", async () => {
    // Persist sequence for one failing attempt: enqueue(1), preparing(2),
    // attempts(3), uploading(4), failed(5). Hold #5 — applyFailure's write.
    const storage = createMemoryStorage();
    const gate = storageGatedAtPut(storage, 5);
    const t = await testQueue({
      storage: gate.storage,
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("x"),
      mime: "text/plain",
    });
    await settle();
    expect((await t.queue.items())[0]!.state).toBe("failed"); // held mid-write (the write is issued, its completion pending)

    expect(await t.queue.discard(view.id)).toBe(true);
    const eventsBefore = t.events.length;
    gate.release();
    await settle();

    const newEvents = t.events.slice(eventsBefore);
    expect(newEvents).toHaveLength(0); // the abandoned failure never surfaced
    expect(await t.queue.items()).toHaveLength(0);
    expect(await t.storage.loadAll()).toHaveLength(0); // the deleted record stays deleted
  });
});
