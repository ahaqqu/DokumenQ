// §3/§4 — enqueue schema, normalization, retention ops (discard/clear/prune),
// and default IndexedDB storage behavior. Engine/upload behavior lives in
// their own suites; the storage-scan invariant lives in integrity.test.ts.
import { describe, expect, it } from "vite-plus/test";
import { indexedDB } from "fake-indexeddb";

import {
  BASE,
  FakeBroadcastProvider,
  FakeClock,
  FakeLockProvider,
  makeBlob,
  reopenQueue,
  settle,
  success201,
  testQueue,
  type TestQueue,
} from "./helpers.ts";
import { createOfflineQueue } from "../src/index.ts";
import { createIndexedDbStorage } from "../src/queue.ts";
import { IDB_STORE_NAME, PROTOCOL_VERSION } from "../src/version.ts";
import { sha256Hex } from "../src/upload.ts";
import type { QueueItem } from "../src/types.ts";

async function enqueueDocument(
  t: TestQueue,
  overrides: Partial<{
    size: number;
    filename: string | undefined;
    mime: string;
    kind: string;
  }> = {},
) {
  const size = overrides.size ?? 100;
  const view = await t.queue.enqueue({
    kind: overrides.kind ?? "document",
    file: makeBlob("a".repeat(size)),
    mime: overrides.mime ?? "application/pdf",
    filename: overrides.filename,
    metadata: { source: "test" },
  });
  await settle(); // the enqueue-time drain (§5.5) completes before assertions
  return view;
}

describe("enqueue (§3/§4 schema)", () => {
  it("returns a queued view with engine-generated UUID v4 id and §4 fields", async () => {
    const t = await testQueue();
    const view = await enqueueDocument(t, { filename: "receipt.pdf" });
    expect(view.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(view.state).toBe("queued");
    expect(view.serverDocId).toBeNull();
    expect(view.ownerKey).toBe("household:42");
    expect(view.kind).toBe("document");
    expect(view.mime).toBe("application/pdf");
    expect(view.filename).toBe("receipt.pdf");
    expect(view.bytes).toBe(100);
    expect(view.sha256).toBe(await sha256Hex(await makeBlob("a".repeat(100)).arrayBuffer()));
    expect(view.protocolVersion).toBe(PROTOCOL_VERSION);
    expect(view.attempts).toBe(0);
    expect(view.nextAttemptAt).toBe(0);
    expect(view.committedAt).toBeNull();
    expect(view.syncedAt).toBeNull();
    expect(view.hasBlob).toBe(true);
    expect("blob" in view).toBe(false); // views never hand the bytes back out
  });

  it("normalizes mime at enqueue (image/jpg → image/jpeg, parameters stripped)", async () => {
    const t = await testQueue();
    expect((await enqueueDocument(t, { mime: "image/jpg" })).mime).toBe("image/jpeg");
    expect((await enqueueDocument(t, { mime: "Text/Plain; charset=utf-8" })).mime).toBe(
      "text/plain",
    );
  });

  it("sanitizes the filename to an ASCII basename, or null when nothing survives (§12)", async () => {
    const t = await testQueue();
    expect((await enqueueDocument(t, { filename: " receipt 01.pdf " })).filename).toBe(
      "receipt 01.pdf",
    );
    // basename after the last / or \, ASCII-printable only, no quote or backslash
    expect(
      (await enqueueDocument(t, { filename: 'C:\\..\\..\\.."quote"/strömpå.pdf' })).filename,
    ).toBe("strmp.pdf");
    // a lone single quote is printable ASCII and embeddable in a quoted-string
    expect((await enqueueDocument(t, { filename: "\"\\'" })).filename).toBe("'");
    expect((await enqueueDocument(t)).filename).toBeNull();
  });

  it("throws TypeError on programmer-invalid input (not a per-item failure)", async () => {
    const t = await testQueue();
    await expect(
      t.queue.enqueue({ kind: "", file: makeBlob("x"), mime: "application/pdf" }),
    ).rejects.toThrow(TypeError);
    await expect(
      t.queue.enqueue({ kind: "d", file: null as unknown as Blob, mime: "application/pdf" }),
    ).rejects.toThrow(TypeError);
    await expect(t.queue.enqueue({ kind: "d", file: makeBlob("x"), mime: "" })).rejects.toThrow(
      TypeError,
    );
    await expect(
      t.queue.enqueue({
        kind: "d",
        file: makeBlob("x"),
        mime: "application/pdf",
        filename: 42 as unknown as string,
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      t.queue.enqueue({
        kind: "d",
        file: makeBlob("x"),
        mime: "application/pdf",
        hashBytes: "zzz",
      }),
    ).rejects.toThrow(TypeError);
  });

  it("accepts a host-precomputed 64-hex hashBytes (§3 sketch; re-verified before the first attempt, §6)", async () => {
    const t = await testQueue();
    const digest = await sha256Hex(await makeBlob("hello").arrayBuffer());
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("hello"),
      mime: "text/plain",
      hashBytes: digest,
    });
    expect(view.sha256).toBe(digest);
  });

  it("oversize fails at enqueue, before the blob is stored, with the limit surfaced (§5.6)", async () => {
    const t = await testQueue(); // maxUploadBytes 10_000
    const view = await enqueueDocument(t, { size: 10_001 });
    expect(view.state).toBe("failed");
    expect(view.failure).toMatchObject({ class: "permanent", code: "oversize" });
    expect(view.failure?.message).toContain("10001");
    expect(view.failure?.message).toContain("10000");
    expect(view.bytes).toBe(10_001); // §4 — bytes kept even when the blob is not
    expect(view.sha256).toBeNull(); // oversized bytes are never hashed (§6 memory bound)
    expect(view.hasBlob).toBe(false);
    const raw = (await t.storage.loadAll())[0] as QueueItem | undefined;
    expect(raw?.blob ?? null).toBeNull();
  });

  it("same bytes enqueued twice = two items, same digest, NO content dedupe (§5.1: re-enqueue is intended)", async () => {
    const t = await testQueue();
    const a = await enqueueDocument(t, { size: 50 });
    const b = await enqueueDocument(t, { size: 50 });
    expect(a.id).not.toBe(b.id);
    expect(a.sha256).toBe(b.sha256);
    expect((await t.queue.items()).length).toBe(2);
  });
});

describe("items / discard / clear (§3)", () => {
  it("items() returns blob-less views oldest-first", async () => {
    const t = await testQueue();
    t.queue.suspend("test"); // keep the items queued so the §8 queued row keeps their blobs
    const a = await enqueueDocument(t, { size: 10 });
    t.clock.advance(1); // distinct createdAt so oldest-first is observable
    const b = await enqueueDocument(t, { size: 11 });
    const items = await t.queue.items();
    expect(items.map((i) => i.id)).toEqual([a.id, b.id]);
    expect(items.every((i) => !("blob" in i))).toBe(true); // bytes never leave the engine
    expect(items.every((i) => i.hasBlob)).toBe(true); // but the retention state is visible (§8)
    expect(items.every((i) => i.state === "queued")).toBe(true);
  });

  it("discard deletes blob + record for any state and emits a discarded event (§5.2/§8)", async () => {
    const t = await testQueue({ fetchHandler: success201() });
    const view = await enqueueDocument(t);
    await t.queue.sync();
    expect((await t.queue.items())[0]?.state).toBe("done");
    expect(await t.queue.discard(view.id)).toBe(true);
    expect((await t.queue.items()).length).toBe(0);
    expect((await t.storage.loadAll()).length).toBe(0);
    const discarded = t.events.find((e) => e.type === "discarded");
    expect(discarded?.type).toBe("discarded");
    if (discarded?.type === "discarded") expect(discarded.item.state).toBe("discarded");
  });

  it("discard on an unknown id is false", async () => {
    const t = await testQueue();
    expect(await t.queue.discard("nope")).toBe(false);
  });

  it("clear() empties the whole queue (OQ-2 logout policy support)", async () => {
    const t = await testQueue();
    await enqueueDocument(t);
    await enqueueDocument(t);
    await t.queue.clear();
    expect((await t.queue.items()).length).toBe(0);
    expect((await t.storage.loadAll()).length).toBe(0);
  });
});

describe("prune (§8 retention table)", () => {
  it("done records keep their metadata after the blob is gone; nothing else to sweep", async () => {
    const t = await testQueue({ fetchHandler: success201() });
    await enqueueDocument(t);
    await t.queue.sync();
    const record = (await t.storage.loadAll())[0] as QueueItem | undefined;
    expect(record?.state).toBe("done");
    expect(record?.serverDocId).not.toBeNull(); // §8 uploaded row: record keeps serverDocId/size/sha256/committedAt
    expect(record?.blob ?? null).toBeNull(); // engine deletes the blob immediately after commit
    const result = await t.queue.prune();
    expect(result.blobsDeleted).toBe(0);
    expect((await t.storage.loadAll()).length).toBe(1); // record kept for display
  });

  it("sweeps a blob a crash left in uploaded state (engine-deletes-after-commit invariant)", async () => {
    const t = await testQueue({ fetchHandler: success201() });
    const view = await enqueueDocument(t);
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    const seeded: QueueItem = {
      ...raw,
      id: view.id,
      state: "uploaded",
      committedAt: t.clock.now(),
      serverDocId: "srv-1",
      failure: null,
      blob: makeBlob("survivor"),
    };
    await t.storage.put(seeded);
    // a fresh engine (e.g. after the crash) loads the seeded record
    const queue2 = await reopenQueue(t);
    const result = await queue2.prune();
    expect(result.blobsDeleted).toBe(1);
    const record = (await t.storage.loadAll())[0] as QueueItem;
    expect(record.blob).toBeNull();
    expect(record.state).toBe("uploaded"); // still awaiting the host
  });

  it("honours the done-settle window: blob kept until syncedAt + settle, deleted after (§8)", async () => {
    const t = await testQueue({ fetchHandler: success201(), config: { doneSettleMs: 1_000 } });
    await enqueueDocument(t);
    await t.queue.sync();
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({
      ...raw,
      blob: makeBlob("leftover"),
      state: "done",
      syncedAt: t.clock.now(),
    });
    const queue2 = await reopenQueue(t, { config: { doneSettleMs: 1_000 } });

    await queue2.prune();
    let record = (await t.storage.loadAll())[0] as QueueItem;
    expect(record.blob).not.toBeNull(); // inside the settle window

    t.clock.advance(1_001);
    await queue2.prune();
    record = (await t.storage.loadAll())[0] as QueueItem;
    expect(record.blob).toBeNull(); // settle elapsed → deleted
    expect(record.state).toBe("done"); // record kept
  });
});

describe("default storage (§4: IndexedDB store dokumenq-offline-v1)", () => {
  async function createOfflineQueueIdb(dbName?: string) {
    const storage = createIndexedDbStorage(dbName);
    const queue = await createOfflineQueue({
      authorizer: {
        authorize: async (op) => ({
          url: `${BASE}/v1/o/${op.docId}?mac=SECRETMAC`,
          docId: op.docId,
        }),
      },
      ownerKey: "household:42",
      storage,
      // Deterministic boundaries: a FakeClock (no real wakeup timers that
      // could fire after storage.close()) and a mocked fetch (never the real
      // network — CI proved that lesson: an NXDOMAIN lookup outlived settle()).
      clock: new FakeClock(),
      fetchImpl: success201() as unknown as typeof fetch,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        triggers: { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 },
      },
      // E2 — isolated provider fakes (Node 26 ships real in-process
      // navigator.locks/BroadcastChannel; the defaults would contend/mirror
      // across tests in the same worker).
      providers: {
        locks: new FakeLockProvider(),
        broadcast: new FakeBroadcastProvider(),
        serviceWorkerWake: null,
      },
    });
    return { queue, storage };
  }

  async function readIdbRecords(dbName = "dokumenq-offline"): Promise<QueueItem[]> {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(dbName);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    try {
      const tx = db.transaction(IDB_STORE_NAME, "readonly");
      return await new Promise<QueueItem[]>((resolve, reject) => {
        const req = tx.objectStore(IDB_STORE_NAME).getAll();
        req.onsuccess = () => resolve(req.result as QueueItem[]);
        req.onerror = () => reject(req.error);
      });
    } finally {
      db.close();
    }
  }

  it("creates the §4 store and persists records in it (fake-indexeddb)", async () => {
    const { queue, storage } = await createOfflineQueueIdb();
    queue.suspend("test"); // keep the item queued so the record still carries its blob
    const view = await queue.enqueue({
      kind: "document",
      file: makeBlob("idb"),
      mime: "text/plain",
    });
    await settle();
    const records = await readIdbRecords();
    expect(records.length).toBe(1);
    expect(records[0]?.id).toBe(view.id);
    expect(records[0]?.blob).not.toBeNull();
    await storage.close(); // release the connection before the next IDB test
  });

  it("opens a database that a NEWER engine already created — no VersionError (§9)", async () => {
    // Simulate the post-deploy old-tab/new-tab case: a DB opened at version 7
    // by a "newer" engine, then the E1 engine opens WITHOUT a version (§9).
    // A dedicated DB name keeps the scenario independent of other tests.
    const dbName = "dokumenq-offline-v7sim";
    const open = indexedDB.open(dbName, 7);
    open.onupgradeneeded = () => {
      open.result.createObjectStore(IDB_STORE_NAME, { keyPath: "id" });
    };
    await new Promise<void>((resolve, reject) => {
      open.onsuccess = () => resolve();
      open.onerror = () => reject(open.error);
    });
    open.result.close();

    const { queue, storage } = await createOfflineQueueIdb(dbName);
    const view = await queue.enqueue({
      kind: "document",
      file: makeBlob("future-proof"),
      mime: "text/plain",
    });
    expect(view.state).toBe("queued");
    await settle();
    const records = await readIdbRecords(dbName);
    expect(records.map((r) => r.id)).toContain(view.id);
    await storage.close(); // the §9 no-version open succeeded against a version-7 DB
  });
});
