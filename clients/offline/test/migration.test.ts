// E3 (§9/§13) — queue migrations: the load-time, stepwise rewrite mechanism.
// The production registry is empty (no schema change ever shipped: E1 #28,
// E2 #30 and E3 all write protocolVersion 1), so every migrating-path test
// injects synthetic steps through the test seam; the refused paths (gap
// below current, unknown-newer) run against the real production registry.
// §9 properties under test: idempotent (stamp-gated, pure steps), resumable
// (one record = one atomic put; a crash between records resumes at the next
// load), never-rewrite/never-delete on refusal.
import { describe, expect, it } from "vite-plus/test";

import { makeBlob, settle, testQueue, reopenQueue } from "./helpers.ts";
import { MIGRATIONS, PROTOCOL_VERSION, migrateRecord } from "../src/version.ts";
import type { MigrationStep } from "../src/version.ts";
import { sha256Hex } from "../src/upload.ts";
import type { QueueItem, QueueStorage } from "../src/types.ts";

/** The synthetic step under test: v0 → v1 renames `legacyName` into `filename`. */
const renameStep: MigrationStep = (item) => {
  const { legacyName, ...rest } = item as QueueItem & { legacyName: string };
  return { ...rest, filename: legacyName, protocolVersion: 1 } as QueueItem;
};

describe("§9 migrateRecord (mechanism)", () => {
  it("the production registry is empty and the current version is 1 — records move E1→E2→E3 without rewrite", () => {
    expect(PROTOCOL_VERSION).toBe(1);
    expect(MIGRATIONS).toEqual({});
  });

  it("a record already at the current version passes through untouched", () => {
    const record = { protocolVersion: 1 } as QueueItem;
    expect(migrateRecord(record)).toBe(record); // same object — no step ran
  });

  it("applies the registered step: v0 record migrates to the current shape", () => {
    const record = { id: "a", protocolVersion: 0, legacyName: "x.pdf" } as unknown as QueueItem;
    const migrated = migrateRecord(record, { 0: renameStep });
    expect(migrated).not.toBeNull();
    expect(migrated!.protocolVersion).toBe(1);
    expect((migrated as QueueItem & { legacyName?: string }).legacyName).toBeUndefined();
    expect((migrated as QueueItem & { filename: string | null }).filename).toBe("x.pdf");
  });

  it("runs a multi-step chain in order (synthetic target above the engine version)", () => {
    const stepA: MigrationStep = (item) => ({ ...item, protocolVersion: 1 }) as QueueItem;
    const stepB: MigrationStep = (item) =>
      ({ ...item, protocolVersion: 2, chainDone: true }) as QueueItem;
    const record = { protocolVersion: 0, chainDone: false } as unknown as QueueItem;
    const migrated = migrateRecord(record, { 0: stepA, 1: stepB }, 2);
    expect(migrated!.protocolVersion).toBe(2);
    expect((migrated as QueueItem & { chainDone: boolean }).chainDone).toBe(true);
  });

  it("returns null when a step is missing (gap below target) — refuse, never guess", () => {
    const record = { protocolVersion: 0 } as QueueItem;
    expect(migrateRecord(record, {})).toBeNull(); // no step at all
    expect(migrateRecord(record, { 1: (i) => ({ ...i, protocolVersion: 2 }) })).toBeNull(); // gap: step for 1 without 0
  });

  it("is idempotent: the input is never mutated and a re-run converges on the same result", () => {
    const record = { id: "a", protocolVersion: 0, legacyName: "x.pdf" } as unknown as QueueItem;
    const snapshot = structuredClone(record);
    const migrated = migrateRecord(record, { 0: renameStep });
    expect(record).toEqual(snapshot); // input untouched (steps must be pure)
    // Re-running the whole chain on a copy of the ORIGINAL converges.
    const again = migrateRecord(structuredClone(snapshot) as QueueItem, { 0: renameStep });
    expect(again).toEqual(migrated);
    // A record already stamped current skips every step entirely.
    expect(migrateRecord(migrated!, { 0: renameStep })).toBe(migrated);
  });

  it("throws on a registry bug: a step must stamp exactly from + 1", () => {
    const stuck: MigrationStep = (item) => ({ ...item, protocolVersion: 0 }); // no advance
    expect(() => migrateRecord({ protocolVersion: 0 } as QueueItem, { 0: stuck }, 1)).toThrow(
      /expected exactly 1/,
    );
    const jump: MigrationStep = (item) => ({ ...item, protocolVersion: 5 }); // +5, not +1
    expect(() => migrateRecord({ protocolVersion: 0 } as QueueItem, { 0: jump }, 1)).toThrow(
      /expected exactly 1/,
    );
  });
});

describe("§9 migration at open (engine integration)", () => {
  /** Build a complete, drainable synthetic record at the given version, digest-matched to its blob. */
  async function syntheticRecord(
    id: string,
    version: number,
    state: QueueItem["state"] = "queued",
  ): Promise<QueueItem> {
    const blob = makeBlob(`synthetic-${id}`);
    const digest = await sha256Hex(await blob.arrayBuffer());
    return {
      id,
      serverDocId: null,
      ownerKey: "household:42",
      kind: "document",
      blob,
      mime: "application/pdf",
      filename: null,
      sha256: digest,
      bytes: blob.size,
      metadata: null,
      state,
      failure: null,
      attempts: 0,
      nextAttemptAt: 0,
      createdAt: 1_700_000_000_000,
      committedAt: null,
      syncedAt: null,
      protocolVersion: version,
      legacyName: "receipt.pdf",
    } as QueueItem;
  }

  it("migrates an older record at load, then processes it normally; storage holds the migrated shape", async () => {
    const t = await testQueue({ migrations: { 0: renameStep } });
    const seeded = await syntheticRecord("0af9e111-1111-4111-8111-111111111111", 0);
    await t.storage.put(seeded);

    const queue2 = await reopenQueue(t, { migrations: { 0: renameStep } });
    expect(
      t.logger.calls.some((c) => c.message === "item.migrated" && c.fields["from"] === 0),
    ).toBe(true);

    let stored = (await t.storage.loadAll())[0]!;
    expect(stored.protocolVersion).toBe(1); // persisted at the current stamp
    expect((stored as QueueItem & { legacyName?: string }).legacyName).toBeUndefined();
    expect(stored.filename).toBe("receipt.pdf");

    // The migrated record drains like any queued item (not foreign, not stranded).
    await queue2.sync();
    await settle();
    const items = await queue2.items();
    expect(items[0]!.state).toBe("done");
    expect(items[0]!.failure).toBeNull();
    stored = (await t.storage.loadAll())[0]!;
    expect(stored.protocolVersion).toBe(1);
  });

  it("a gap record (below current, no step) is refused: overlay only, storage record untouched", async () => {
    const t = await testQueue(); // production registry — no steps
    const seeded = await syntheticRecord("0af9e222-2222-4222-8222-222222222222", 0);
    await t.storage.put(seeded);
    const before = (await t.storage.loadAll())[0]!;

    const queue2 = await reopenQueue(t);
    const items = await queue2.items();
    const foreign = items[0]!;
    expect(foreign.state).toBe("failed");
    expect(foreign.failure).toMatchObject({ class: "blocked", code: "unsupported-version" });
    expect(foreign.failure?.message).toMatch(/predates this engine/);
    expect(foreign.failure?.message).toMatch(/no migration step is registered/);
    expect(t.logger.calls.some((c) => c.message === "item.unmigratable-version")).toBe(true);

    await queue2.sync();
    await queue2.prune();
    expect(await queue2.discard(foreign.id)).toBe(false); // never deleted (§9)
    expect(await queue2.retry(foreign.id)).toMatchObject({
      accepted: false,
      reason: { code: "not-found" },
    });
    expect((await t.storage.loadAll())[0]).toEqual(before); // byte-identical: never rewritten (§9)
  });

  it("is resumable: a crash between record rewrites migrates the rest at the next load", async () => {
    const t = await testQueue({ migrations: { 0: renameStep } });
    const first = await syntheticRecord("0af9e333-3333-4333-8333-333333333333", 0);
    const second = await syntheticRecord("0af9e444-4444-4444-8444-444444444444", 0);
    await t.storage.put(first);
    await t.storage.put(second);

    // Faulty storage: the first migrated put of the reopened engine fails (the crash).
    let faulted = false;
    const inner = t.storage;
    const flaky: QueueStorage = {
      ...inner,
      async put(item: QueueItem): Promise<void> {
        if (!faulted && item.id === first.id && item.protocolVersion === 1) {
          faulted = true;
          throw new Error("simulated crash mid-migration");
        }
        await inner.put(item);
      },
    };
    // The failed open IS the crash: the first record stays at v0, the second's put never ran.
    await expect(reopenQueue(t, { migrations: { 0: renameStep }, storage: flaky })).rejects.toThrow(
      "simulated crash mid-migration",
    );
    expect(faulted).toBe(true);
    expect((await t.storage.loadAll()).map((r) => r.protocolVersion)).toEqual([0, 0]);

    // Reopen without the fault: the next load migrates the remainder.
    const queue3 = await reopenQueue(t, { migrations: { 0: renameStep } });
    await queue3.sync();
    await settle();
    const stored = await t.storage.loadAll();
    expect(stored.map((r) => r.protocolVersion)).toEqual([1, 1]);
    const items = await queue3.items();
    expect(items.every((i) => i.state === "done")).toBe(true);
    expect(items.every((i) => i.filename === "receipt.pdf")).toBe(true);
  });

  it("migration runs before crash recovery: a mid-flight older record migrates, then recovers to queued", async () => {
    const t = await testQueue({ migrations: { 0: renameStep } });
    const seeded = await syntheticRecord("0af9e555-5555-4555-8555-555555555555", 0, "uploading");
    seeded.serverDocId = seeded.id; // stuck mid-flight by the older engine
    await t.storage.put(seeded);

    const queue2 = await reopenQueue(t, { migrations: { 0: renameStep } });
    await queue2.sync();
    await settle();
    const items = await queue2.items();
    expect(items[0]!.state).toBe("done"); // recovery queued it, the drain finished it
    expect(items[0]!.filename).toBe("receipt.pdf"); // migrated shape throughout
    const stored = (await t.storage.loadAll())[0]!;
    expect(stored.protocolVersion).toBe(1);
  });

  it("mixed storage: current, newer, and gap records are each handled per §9 without deleting anything", async () => {
    const t = await testQueue(); // production registry
    const current = await syntheticRecord("0af9e666-6666-4666-8666-666666666666", 1);
    const newer = await syntheticRecord("0af9e777-7777-4777-8777-777777777777", 99);
    const gap = await syntheticRecord("0af9e888-8888-4888-8888-888888888888", 0);
    await t.storage.put(current);
    await t.storage.put(newer);
    await t.storage.put(gap);

    const queue2 = await reopenQueue(t);
    const items = await queue2.items();
    const byId = new Map(items.map((i) => [i.id, i]));
    expect(byId.get(current.id)!.state).toBe("queued"); // known version: writable, drainable
    expect(byId.get(newer.id)!.failure?.message).toMatch(/newer than this engine/);
    expect(byId.get(gap.id)!.failure?.message).toMatch(/predates this engine/);
    expect(queue2.status().byState).toMatchObject({ queued: 1, foreign: 2 });
    expect(await t.storage.loadAll()).toHaveLength(3); // nothing deleted
  });
});
