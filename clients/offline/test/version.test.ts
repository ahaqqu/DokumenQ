// §9 — versioning rules: unknown-version refusal, never-rewrite/never-delete,
// no downgrade-write, and the constants that pin the §4 store shape.
import { describe, expect, it } from "vite-plus/test";

import { makeBlob, settle, testQueue, type TestQueue } from "./helpers.ts";
import { reopenQueue } from "./helpers.ts";
import { IDB_DB_NAME, IDB_STORE_NAME, PROTOCOL_VERSION, isKnownVersion } from "../src/version.ts";
import type { QueueItem } from "../src/types.ts";

async function enqueueDoc(t: TestQueue) {
  const view = await t.queue.enqueue({
    kind: "document",
    file: makeBlob("a".repeat(10)),
    mime: "application/pdf",
  });
  await settle();
  return view;
}

/** Seed a record with a foreign (unknown) protocolVersion, then reopen the queue over it. */
async function foreignVersionQueue(version: number): Promise<{
  t: TestQueue;
  queue2: Awaited<ReturnType<typeof reopenQueue>>;
  id: string;
  before: QueueItem;
}> {
  const t = await testQueue();
  const view = await enqueueDoc(t);
  const raw = (await t.storage.loadAll())[0] as QueueItem;
  const seeded: QueueItem = { ...raw, protocolVersion: version };
  await t.storage.put(seeded);
  const before = (await t.storage.loadAll())[0] as QueueItem;
  const queue2 = await reopenQueue(t);
  return { t, queue2, id: view.id, before };
}

describe("§9 unknown-version refusal", () => {
  it.each([2, 99])(
    "protocolVersion %i (newer): surfaced blocked(unsupported-version), never processed",
    async (version) => {
      const { t, queue2, id } = await foreignVersionQueue(version);
      const items = await queue2.items();
      const foreign = items.find((i) => i.id === id)!;
      expect(foreign.state).toBe("failed");
      expect(foreign.failure).toMatchObject({ class: "blocked", code: "unsupported-version" });
      expect(foreign.failure?.message).toMatch(/newer than this engine/);
      expect(foreign.failure?.message).toMatch(/update the app/);
      expect(foreign.failure?.message).toContain(String(version));

      // never processed: no NEW authorize, no NEW PUT (the record is read-only)
      const authorizeBefore = t.authorizer.calls.length;
      const putBefore = t.fetch.callCount();
      await queue2.sync();
      expect(t.authorizer.calls.length).toBe(authorizeBefore);
      expect(t.fetch.callCount()).toBe(putBefore);
    },
  );

  it("protocolVersion 0 (older, production registry has no step): refused with the predates message", async () => {
    // The production registry is empty (no schema change ever shipped), so a
    // below-current record is a gap: same §9 refusal, distinct message.
    const { t, queue2, id } = await foreignVersionQueue(0);
    const items = await queue2.items();
    const foreign = items.find((i) => i.id === id)!;
    expect(foreign.state).toBe("failed");
    expect(foreign.failure).toMatchObject({ class: "blocked", code: "unsupported-version" });
    expect(foreign.failure?.message).toMatch(/predates this engine/);
    expect(foreign.failure?.message).toMatch(/no migration step is registered/);
    expect(await queue2.discard(id)).toBe(false); // still never deleted (§9)
    expect((await t.storage.loadAll())[0]).toMatchObject({ protocolVersion: 0 }); // never rewritten
  });

  it("protocolVersion NaN (corrupt record): refused with the blocked overlay — open still succeeds, record untouched", async () => {
    // R531-A1: NaN fails every classifier — not known, not newer (`NaN > 1`
    // is false), not migratable (`NaN < 1` is false, so migrateRecord used to
    // return it unchanged and persist's §9 guard rejected EVERY open). It
    // must surface as foreign instead, like any unknown version.
    const { t, queue2, id, before } = await foreignVersionQueue(NaN);
    const items = await queue2.items();
    const foreign = items.find((i) => i.id === id)!;
    expect(foreign.state).toBe("failed");
    expect(foreign.failure).toMatchObject({ class: "blocked", code: "unsupported-version" });
    expect(foreign.failure?.message).toMatch(/not an integer/);
    expect(foreign.failure?.message).toContain("NaN");
    expect(t.logger.calls.some((c) => c.message === "item.corrupt-version")).toBe(true);

    // never processed: no NEW authorize, no NEW PUT (the record is read-only)
    const authorizeBefore = t.authorizer.calls.length;
    const putBefore = t.fetch.callCount();
    await queue2.sync();
    await queue2.prune();
    expect(t.authorizer.calls.length).toBe(authorizeBefore);
    expect(t.fetch.callCount()).toBe(putBefore);
    expect(await queue2.discard(id)).toBe(false); // never deleted (§9)

    const after = (await t.storage.loadAll())[0] as QueueItem;
    expect(after).toEqual(before); // untouched in storage — no state/failure write-back
    expect(after.protocolVersion).toBeNaN(); // the corrupt stamp survives the round-trip
  });

  it.each([
    [0.5, "not an integer"],
    [Infinity, "newer than this engine"],
  ] as const)(
    "protocolVersion %s: refusal classification preserved through the non-integer guard",
    async (version, fragment) => {
      // R531-A1 hardening must not shift the previously correct verdicts: a
      // fractional version is refused (non-integer message), and Infinity is
      // still classified as unknown-NEWER ("update the app"), not corrupt.
      const { queue2, id } = await foreignVersionQueue(version);
      const foreign = (await queue2.items()).find((i) => i.id === id)!;
      expect(foreign.state).toBe("failed");
      expect(foreign.failure).toMatchObject({ class: "blocked", code: "unsupported-version" });
      expect(foreign.failure?.message).toMatch(fragment);
    },
  );

  it("never rewritten, never deleted: the raw record is byte-identical after sync/prune/discard/clear", async () => {
    const { t, queue2, id } = await foreignVersionQueue(2);
    const before = (await t.storage.loadAll())[0] as QueueItem;

    await queue2.sync();
    await queue2.prune();
    expect(await queue2.discard(id)).toBe(false); // unknown-version items cannot be discarded (§9)
    await queue2.clear(); // logout policy — still never deletes unknown-version records (§9)
    await queue2.retry(id); // → not-found among writable records

    const after = (await t.storage.loadAll())[0] as QueueItem;
    expect(after).toEqual(before); // untouched: no state, failure, attempts, or field mutation
    expect(after.protocolVersion).toBe(2);
  });

  it("retry on an unknown-version id reports not-found (it is not a writable record)", async () => {
    const { queue2, id } = await foreignVersionQueue(2);
    const result = await queue2.retry(id);
    expect(result.accepted).toBe(false);
    expect(result.reason).toMatchObject({ code: "not-found" });
  });
});

describe("§9 constants + helpers", () => {
  it("pins the schema/protocol version and the §4 store name", () => {
    expect(PROTOCOL_VERSION).toBe(1);
    expect(IDB_STORE_NAME).toBe("dokumenq-offline-v1");
    expect(IDB_DB_NAME).toBe("dokumenq-offline");
  });

  it("isKnownVersion accepts exactly the current version", () => {
    expect(isKnownVersion({ protocolVersion: 1 })).toBe(true);
    for (const v of [0, 2, 99, -1, NaN, 0.5])
      expect(isKnownVersion({ protocolVersion: v })).toBe(false);
  });
});

describe("§9 refusal does not disturb the healthy neighbours", () => {
  it("known-version items still enqueue, drain, and prune alongside a foreign record", async () => {
    const { t, queue2, id } = await foreignVersionQueue(2);
    const fresh = await queue2.enqueue({
      kind: "document",
      file: makeBlob("b".repeat(10)),
      mime: "text/plain",
    });
    await settle();
    const items = await queue2.items();
    expect(items.find((i) => i.id === fresh.id)!.state).toBe("done");
    expect(items.find((i) => i.id === id)!.failure?.code).toBe("unsupported-version");
    expect((await t.storage.loadAll()).length).toBe(2); // both records persist
  });
});
