// Multi-tab coordination tests (docs/OFFLINE-SYNC.md §7.1, E2): Web Locks
// leader election + follower stand-down, per-item claims, the BroadcastChannel
// mirror, the no-Web-Locks writerEpoch/heartbeat fallback, single-tab
// surfacing — and the closure of E1's documented caveat ("two engine
// instances over one storage both act on the shared commit backlog").
//
// All "tabs" are engine instances over ONE memory storage with SHARED fake
// providers (FakeLockProvider over one held-map, FakeBroadcastProvider over
// one bus) — the injectable seams §3 mandates for the browser APIs.
import { describe, expect, it } from "vite-plus/test";

import {
  coordinationDbNameFor,
  createDefaultLockProvider,
  createIndexedDbCoordinationStorage,
  SYNC_LOCK_NAME,
  itemLockName,
  resolveMultiTabCoordinator,
} from "../src/multitab.ts";
import { createOfflineQueue } from "../src/index.ts";
import { createMemoryStorage } from "../src/queue.ts";
import { sha256Hex } from "../src/upload.ts";
import {
  FakeBroadcastProvider,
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
} from "./helpers.ts";
import type { CoordinationStorage, QueueItem, QueueStorage, StateChange } from "../src/types.ts";
import type { OfflineQueue } from "../src/types.ts";

const NO_TRIGGERS = { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 };

/** A fetch handler whose PUTs hang until released (gated drain). */
function gated201() {
  const pending: Array<() => void> = [];
  let open = false;
  const handler = async (input: URL, init: RequestInit): Promise<Response> => {
    if (!open) await new Promise<void>((resolve) => pending.push(resolve));
    return success201()(input, init);
  };
  return {
    handler,
    releaseAll: () => {
      while (pending.length > 0) pending.shift()!();
    },
    /** Release pending PUTs AND let every subsequent PUT through. */
    openDrain: () => {
      open = true;
      while (pending.length > 0) pending.shift()!();
    },
  };
}

/** Seed one queued record (with a valid blob digest) directly into storage — bypasses enqueue's kick. */
async function seedQueued(
  storage: QueueStorage,
  clock: FakeClock,
  content: string,
): Promise<QueueItem> {
  const blob = makeBlob(content);
  const item: QueueItem = {
    id: crypto.randomUUID(),
    serverDocId: null,
    ownerKey: "household:42",
    kind: "document",
    blob,
    mime: "text/plain",
    filename: null,
    sha256: await sha256Hex(await blob.arrayBuffer()),
    bytes: blob.size,
    metadata: null,
    state: "queued",
    failure: null,
    attempts: 0,
    nextAttemptAt: 0,
    createdAt: clock.now(),
    committedAt: null,
    syncedAt: null,
    protocolVersion: 1,
  };
  await storage.put(item);
  return item;
}

interface Tab {
  queue: OfflineQueue;
  authorizer: StubAuthorizer;
  fetch: FetchMock;
  events: StateChange[];
  logger: RecordingLogger;
  locks: FakeLockProvider;
  broadcast: FakeBroadcastProvider;
}

/** Two engine instances over ONE storage, sharing one Web Locks registry and one mirror bus. */
async function twoTabs(
  fetchHandler?: (input: URL, init: RequestInit) => Response | Promise<Response>,
) {
  const storage = createMemoryStorage();
  const clock = new FakeClock();
  const held = new Map<string, true>();
  const bus = new Set<FakeBroadcastProvider>();
  const locksA = new FakeLockProvider(held);
  const locksB = new FakeLockProvider(held);
  const broadcastA = new FakeBroadcastProvider(bus);
  const broadcastB = new FakeBroadcastProvider(bus);

  const makeTab = async (
    locks: FakeLockProvider,
    broadcast: FakeBroadcastProvider,
  ): Promise<Tab> => {
    const authorizer = new StubAuthorizer();
    const fetch = new FetchMock(fetchHandler ?? success201());
    const events: StateChange[] = [];
    const logger = new RecordingLogger();
    const queue = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage,
      clock,
      logger,
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks, broadcast },
    });
    queue.onStateChange((change) => events.push(change));
    return { queue, authorizer, fetch, events, logger, locks, broadcast };
  };

  const a = await makeTab(locksA, broadcastA);
  const b = await makeTab(locksB, broadcastB);
  return { storage, clock, held, a, b };
}

describe("leader election + follower stand-down (§7.1)", () => {
  it("only the leader acts after election: two instances over one storage, one drain (E1 caveat closed)", async () => {
    const gate = gated201();
    const t = await twoTabs(gate.handler);

    // Tab A leads: its enqueue kicks a pass that acquires the sync lock and
    // hangs in the PUT (so the election window is observable).
    await t.a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(t.a.fetch.callCount()).toBe(1); // A is uploading item 1, lock held

    // Tab B enqueues while A's pass holds the lock: B's sync stands down.
    await t.b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(t.b.authorizer.calls.length).toBe(0); // B never minted a URL — §7.1 follower
    expect(t.b.fetch.callCount()).toBe(0);

    // A's pass adopts B's mirrored record and drains BOTH items.
    gate.openDrain();
    await settle();
    await settle();
    expect(t.a.authorizer.calls.length).toBe(2);
    expect(t.a.fetch.callCount()).toBe(2);

    const itemsA = await t.a.queue.items();
    const itemsB = await t.b.queue.items();
    expect(itemsA.map((i) => i.state)).toEqual(["done", "done"]);
    expect(itemsB.map((i) => i.state)).toEqual(["done", "done"]);
    expect(itemsB.map((i) => i.id)).toEqual(itemsA.map((i) => i.id));
  });

  it("a follower sync() stands down while the leader holds the drain pass (no queuing behind it)", async () => {
    const gate = gated201();
    const t = await twoTabs(gate.handler);
    await t.a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(t.a.fetch.callCount()).toBe(1); // PUT in flight, lock held

    const started = Date.now();
    await t.b.queue.sync(); // must NOT queue behind the leader's pass
    expect(Date.now() - started).toBeLessThan(1_000); // stand-down is immediate
    expect(t.b.authorizer.calls.length).toBe(0);

    gate.releaseAll();
    await settle();
    expect(t.a.fetch.callCount()).toBe(1);
    expect((await t.a.queue.items())[0]!.state).toBe("done");
  });

  it("leadership is re-decided per pass: after the leader goes idle, the other tab may lead", async () => {
    const t = await twoTabs();
    // A drains its item and goes idle (lock released — §7.1: acquired only for a drain pass).
    await t.a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await t.a.queue.items())[0]!.state).toBe("done");

    // B leads the next pass (its enqueue kicks; the lock is free).
    await t.b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(t.b.authorizer.calls.length).toBe(1);
    expect(t.b.fetch.callCount()).toBe(1);
    expect((await t.b.queue.items())[1]!.state).toBe("done");
  });
});

describe("per-item claims (§7.1)", () => {
  it("the actual upload holds the short dokumenq-offline-item-<id> claim", async () => {
    const gate = gated201();
    const t = await twoTabs(gate.handler);
    const view = await t.a.queue.enqueue({
      kind: "document",
      file: makeBlob("one"),
      mime: "text/plain",
    });
    await settle();
    // While the PUT is in flight, both the sync lock and the item claim are held by A.
    expect(t.a.locks.isActive(SYNC_LOCK_NAME)).toBe(true);
    expect(t.a.locks.isActive(itemLockName(view.id))).toBe(true);
    expect(t.a.locks.acquisitions).toContain(itemLockName(view.id));
    gate.releaseAll();
    await settle();
    expect(t.a.locks.isActive(itemLockName(view.id))).toBe(false); // released between items (§7.1)
    expect(t.a.locks.isActive(SYNC_LOCK_NAME)).toBe(false); // released after the pass
  });

  it("a contended item claim skips the item for that pass (no duplicate upload)", async () => {
    const held = new Map<string, true>();
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const authorizer = new StubAuthorizer();
    const fetch = new FetchMock(success201());
    const engineLocks = new FakeLockProvider(held);
    const externalLocks = new FakeLockProvider(held);

    const queue = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage,
      clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: engineLocks, broadcast: null },
    });
    const item = await seedQueued(storage, clock, "claimed-elsewhere");

    // A foreign holder (e.g. a future SW context on the same lock name) keeps
    // the item claim while the engine's pass runs: the item must be skipped.
    let releaseClaim!: () => void;
    const claimGate = new Promise<void>((resolve) => {
      releaseClaim = resolve;
    });
    const externalRun = externalLocks.tryRun(itemLockName(item.id), async () => {
      await claimGate;
    });
    await settle();
    expect(externalLocks.isActive(itemLockName(item.id))).toBe(true);

    await queue.sync();
    await settle();
    expect(fetch.callCount()).toBe(0); // skipped — §7.1 claim contended

    releaseClaim();
    await externalRun;
    await queue.sync(); // next pass: the claim is free
    await settle();
    expect(fetch.callCount()).toBe(1);
    expect((await queue.items())[0]!.state).toBe("done");
  });
});

describe("state mirror over BroadcastChannel (§7.1 — mirroring only)", () => {
  it("the leader mirrors transitions; followers apply them and emit cross-tab events", async () => {
    const t = await twoTabs();
    const item = await t.a.queue.enqueue({
      kind: "document",
      file: makeBlob("one"),
      mime: "text/plain",
    });
    await settle();

    // A posted its enqueue + transitions…
    expect(t.a.broadcast.posted.some((m) => m.type === "record")).toBe(true);
    // …and B applied them: B's events include A's enqueue (adopted) and the final done.
    const bEnqueues = t.b.events.filter((e) => e.type === "enqueue" && e.item.id === item.id);
    expect(bEnqueues.length).toBeGreaterThanOrEqual(1);
    const bDone = t.b.events.find(
      (e) => e.type === "transition" && e.item.id === item.id && e.item.state === "done",
    );
    expect(bDone).toBeDefined();
    // B's display state matches A's exactly.
    expect((await t.b.queue.items())[0]!.state).toBe("done");
    // B's applied mirror was not re-posted by B (loop prevention): B only
    // ever posted what its own ops produced (nothing here).
    expect(t.b.broadcast.posted).toHaveLength(0);
    // And A never received its own posts back (its records are single objects).
    expect((await t.a.queue.items())[0]!.state).toBe("done");
  });

  it("a follower enqueues while the leader is idle: exactly one tab uploads, both converge", async () => {
    const t = await twoTabs();
    const item = await t.b.queue.enqueue({
      kind: "document",
      file: makeBlob("one"),
      mime: "text/plain",
    });
    await settle();
    const uploads = t.a.fetch.callCount() + t.b.fetch.callCount();
    expect(uploads).toBe(1);
    const states = [(await t.a.queue.items())[0]!.state, (await t.b.queue.items())[0]!.state];
    expect(states).toEqual(["done", "done"]);
    expect((await t.a.queue.items())[0]!.id).toBe(item.id);
  });

  it("discard mirrors: a discard on one tab removes the record and emits on the other", async () => {
    const t = await twoTabs();
    const item = await t.a.queue.enqueue({
      kind: "document",
      file: makeBlob("one"),
      mime: "text/plain",
    });
    await settle();
    expect(await t.a.queue.discard(item.id)).toBe(true);
    await settle();
    expect(await t.b.queue.items()).toHaveLength(0);
    const bDiscarded = t.b.events.find((e) => e.type === "discarded" && e.item.id === item.id);
    expect(bDiscarded).toBeDefined();
  });

  it("clear mirrors: a logout clear on one tab empties the other tab’s view (§7.2)", async () => {
    const t = await twoTabs();
    await t.a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    await t.a.queue.clear();
    await settle();
    expect(await t.b.queue.items()).toHaveLength(0);
  });

  it("unknown-version records are never adopted from the mirror (§9)", async () => {
    const t = await twoTabs();
    const foreign = {
      id: "00000000-0000-4000-8000-000000000000",
      serverDocId: null,
      ownerKey: "household:42",
      kind: "document",
      blob: null,
      mime: "text/plain",
      filename: null,
      sha256: null,
      bytes: 1,
      metadata: null,
      state: "queued",
      failure: null,
      attempts: 0,
      nextAttemptAt: 0,
      createdAt: t.clock.now(),
      committedAt: null,
      syncedAt: null,
      protocolVersion: 99,
    };
    t.a.broadcast.post({ v: 1, type: "record", item: foreign as never });
    await settle();
    const bItems = await t.b.queue.items();
    expect(bItems.find((i) => i.id === foreign.id)).toBeUndefined(); // not adopted
    expect(t.b.fetch.callCount()).toBe(0); // and never uploaded by the older engine
  });
});

describe("no-Web-Locks fallback: compare-and-set writerEpoch + heartbeat (§7.1)", () => {
  /** One epoch-mode tab fixture with per-test handlers. */
  async function epochTab(opts: {
    coordination: CoordinationStorage;
    storage?: QueueStorage;
    clock: FakeClock;
    fetchHandler?: (input: URL, init: RequestInit) => Response | Promise<Response>;
    bus?: Set<FakeBroadcastProvider>;
  }): Promise<Tab> {
    const authorizer = new StubAuthorizer();
    const fetch = new FetchMock(opts.fetchHandler ?? success201());
    const events: StateChange[] = [];
    const logger = new RecordingLogger();
    const queue = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage: opts.storage ?? createMemoryStorage(),
      clock: opts.clock,
      logger,
      fetchImpl: fetch.impl,
      // Pinned jitter: backoff schedules must be deterministic across tabs
      // (a Math.random jitter > 25 s would make the frozen leader's item
      // not-yet-due from B's clock's view — an order-dependent flake).
      config: { baseUrl: BASE, maxUploadBytes: 10_000, random: () => 0.5, triggers: NO_TRIGGERS },
      providers: {
        locks: null,
        coordination: opts.coordination,
        broadcast: new FakeBroadcastProvider(opts.bus),
      },
    });
    queue.onStateChange((change) => events.push(change));
    return {
      queue,
      authorizer,
      fetch,
      events,
      logger,
      locks: new FakeLockProvider(new Map()),
      broadcast: new FakeBroadcastProvider(),
    };
  }

  it("falls back to the epoch claim when navigator.locks is missing; only one tab uploads", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const bus = new Set<FakeBroadcastProvider>();
    const gate = gated201();
    const a = await epochTab({ coordination, storage, clock, fetchHandler: gate.handler, bus });
    const b = await epochTab({ coordination, storage, clock, bus });
    expect(a.queue.status().multiTab.mode).toBe("epoch");

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(a.authorizer.calls.length).toBe(1); // A claimed (epoch CAS) and is uploading
    expect(await coordination.get("writer")).not.toBeNull(); // claim held mid-pass

    // B enqueues while A holds the claim: B stands down (claim fresh).
    await b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(b.authorizer.calls.length).toBe(0);
    expect(b.fetch.callCount()).toBe(0);

    // A finishes item 1, adopts B's mirrored record, and drains BOTH items.
    gate.openDrain();
    await settle();
    await settle();
    expect(a.authorizer.calls.length).toBe(2);
    expect(b.authorizer.calls.length).toBe(0);
    expect((await a.queue.items()).map((i) => i.state)).toEqual(["done", "done"]);
    expect((await b.queue.items()).map((i) => i.state)).toEqual(["done", "done"]);
  });

  it("a stale (crashed) claim is taken over by the next tab via CAS", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clockA = new FakeClock();
    const clockB = new FakeClock();
    // NO shared mirror here: this test pins the CLAIM takeover in isolation
    // (the epoch-overlap race between a re-asserting frozen leader and the
    // claimant is disclosed on EpochCoordinator; mirror interplay is pinned
    // by the locks-mode suites).
    // A's network fails: its item ends in backoff, so the claim STAYS held
    // (§7 drain-vs-idle keeps a claim while retries are pending).
    const a = await epochTab({
      coordination,
      storage,
      clock: clockA,
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    const b = await epochTab({
      coordination,
      storage,
      clock: clockB,
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await a.queue.items())[0]!.state).toBe("failed"); // backoff pending
    const claimBefore = await coordination.get("writer");
    expect(claimBefore).not.toBeNull();

    // "Tab A froze" (its clock — and therefore its heartbeat — stops), while
    // real time (tab B's clock) moves past the staleness window.
    clockB.advance(25_000);

    // B enqueues: its kick sees a STALE claim and takes over via CAS (epoch+1).
    // As the new leader over the shared storage, B drains ALL due work: the
    // frozen leader's item (its backoff expired from B's clock's view) and
    // its own. Both networks fail, so both end in backoff and B's claim
    // STAYS held (§7 drain-vs-idle) — observable for the takeover assertions.
    await b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(b.authorizer.calls.length).toBe(2); // B leads now and drained both due items
    expect((await b.queue.items()).every((i) => i.state === "failed")).toBe(true);
    const claimAfter = await coordination.get("writer");
    expect(claimAfter!.epoch).toBeGreaterThan(claimBefore!.epoch);
    expect(claimAfter!.holder).not.toBe(claimBefore!.holder);

    // The frozen tab never regains leadership while B's claim is fresh.
    await a.queue.sync();
    await settle();
    expect(a.authorizer.calls.length).toBe(1);
  });

  it("a live claim is never stolen: a fresh claimant stands down", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clockA = new FakeClock();
    const clockB = new FakeClock();
    // The leader: failing network + a long backoff curve, so its claim stays
    // held and no wakeup fires inside the 25 s advance (first retry at +30 s).
    const leader = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage,
      clock: clockA,
      logger: new RecordingLogger(),
      fetchImpl: (async () => {
        throw new TypeError("offline");
      }) as unknown as typeof fetch,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 60_000, maxMs: 120_000 },
        triggers: NO_TRIGGERS,
      },
      providers: { locks: null, coordination, broadcast: null },
    });
    const b = await epochTab({ coordination, storage, clock: clockB });

    await leader.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    const claim = await coordination.get("writer");
    expect(claim).not.toBeNull();

    // Both clocks move; A's heartbeat fires and refreshes the claim — B must
    // stand down, not steal.
    clockA.advance(25_000);
    await settle();
    clockB.advance(25_000);
    await b.queue.sync();
    expect(b.authorizer.calls.length).toBe(0); // fresh claimant stood down

    const refreshed = await coordination.get("writer");
    expect(refreshed!.holder).toBe(claim!.holder);
    expect(refreshed!.heartbeatAt).toBeGreaterThan(claim!.heartbeatAt);
  });

  it("a suspended leader stands down: a follower takes over, resume re-elects (E2-A2)", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clockA = new FakeClock();
    const clockB = new FakeClock();
    // A's network fails: its item ends in backoff, so A holds the claim.
    const a = await epochTab({
      coordination,
      storage,
      clock: clockA,
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    const b = await epochTab({ coordination, storage, clock: clockB });

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await a.queue.items())[0]!.state).toBe("failed"); // backoff pending
    expect(await coordination.get("writer")).not.toBeNull(); // claim held

    // A suspends (host policy, §7.2): it cannot act, so it must not keep the
    // claim heartbeating forever (E2-A2 — a resumed follower would stand
    // down indefinitely). Idle suspend releases IMMEDIATELY — no staleness
    // wait needed.
    a.queue.suspend("signed out");
    await settle();
    expect(await coordination.get("writer")).toBeNull();

    // B takes over and drains its own item — the lock-out is gone.
    const bView = await b.queue.enqueue({
      kind: "document",
      file: makeBlob("two"),
      mime: "text/plain",
    });
    await settle();
    expect(b.authorizer.calls.length).toBe(1);
    expect((await b.queue.items()).find((i) => i.id === bView.id)!.state).toBe("done");

    // A resumes: re-elects through the normal CAS path (either re-claiming
    // after B's idle release, or standing down while B's fresh claim holds —
    // both are correct §7.1 outcomes); it never acts while suspended-then-
    // resumed against a fresh foreign claim.
    a.queue.resume();
    await settle();
    expect(await coordination.get("writer")).not.toBeNull(); // leadership exists (A or B)
    expect(a.authorizer.calls.length).toBe(1); // no new attempt: A's item is still in backoff (its clock never moved)
  });

  it("a suspension landing MID-PASS releases the claim once the finishing item settles (E2-A2)", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const gate = gated201();
    const a = await epochTab({ coordination, storage, clock, fetchHandler: gate.handler });

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(await coordination.get("writer")).not.toBeNull(); // mid-pass, claim held

    // Suspend while the PUT is in flight: the claim must STAY (no widened
    // overlap — the finishing item completes first).
    a.queue.suspend("signed out");
    await settle();
    expect(await coordination.get("writer")).not.toBeNull();

    // The in-flight item settles; the drain loop breaks (suspended) and the
    // pass-end predicate releases the claim.
    gate.openDrain();
    await settle();
    expect(await coordination.get("writer")).toBeNull();
  });

  it("concurrent claimants on a stale record: exactly one CAS wins, exactly one uploads", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clock = new FakeClock();

    // Seed the item AND a crashed leader's stale claim BEFORE the tabs open,
    // so both engines load the item at construction.
    await storage.open();
    await seedQueued(storage, clock, "seed");
    await coordination.open();
    await coordination.compareAndSet("writer", null, {
      epoch: 5,
      holder: "ghost-instance",
      heartbeatAt: clock.now() - 30_000,
    });

    const bus = new Set<FakeBroadcastProvider>();
    const tab1 = await epochTab({ coordination, storage, clock, bus });
    const tab2 = await epochTab({ coordination, storage, clock, bus });

    // Both tabs race to claim the stale record and drain the same item.
    await Promise.all([tab1.queue.sync(), tab2.queue.sync()]);
    await settle();

    const uploads = tab1.authorizer.calls.length + tab2.authorizer.calls.length;
    expect(uploads).toBe(1); // exactly one claimant won and acted
    expect((await tab1.queue.items())[0]!.state).toBe("done");
    expect((await tab2.queue.items())[0]!.state).toBe("done");
    // The winner wrote epoch 6 under a NEW holder (the idle-release removes
    // the record afterwards — §7 drain-vs-idle), so assert via CAS history.
    const takeover = coordination.successfulWrites.find((r) => r.epoch === 6);
    expect(takeover).toBeDefined();
    expect(takeover!.holder).not.toBe("ghost-instance");
  });

  it("drain-vs-idle: the claim is released when nothing is pending (§7)", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const a = await epochTab({ coordination, storage, clock });
    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await a.queue.items())[0]!.state).toBe("done");
    expect(await coordination.get("writer")).toBeNull(); // idle → stood down
  });

  it("dispose stands the epoch claim down (§7 leader stand-down)", async () => {
    const coordination = new FakeCoordinationStorage();
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage,
      clock,
      logger: new RecordingLogger(),
      fetchImpl: (async () => {
        throw new TypeError("offline");
      }) as unknown as typeof fetch,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: null, coordination, broadcast: null },
    });
    await queue.enqueue({ kind: "document", file: makeBlob("retry-me"), mime: "text/plain" });
    await settle();
    expect((await queue.items())[0]!.state).toBe("failed"); // backoff pending
    expect(await coordination.get("writer")).not.toBeNull(); // claim held while pending

    await queue.dispose();
    expect(await coordination.get("writer")).toBeNull(); // released on stand-down
  });
});

describe("single-tab mode (§7.1 last resort — surfaced, not silent)", () => {
  it("without locks and without a coordination store, mode is single-tab and is warned", async () => {
    const logger = new RecordingLogger();
    const authorizer = new StubAuthorizer();
    const fetch = new FetchMock(success201());
    const queue = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage: createMemoryStorage(),
      clock: new FakeClock(),
      logger,
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: null, coordination: null, broadcast: null },
    });
    expect(queue.status().multiTab.mode).toBe("single-tab");
    expect(
      logger.calls.some((c) => c.message === "multitab.single-tab" && c.level === "warn"),
    ).toBe(true);

    // Sync still works — degraded, but surfaced (§7.1: rather than pretending).
    await queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(fetch.callCount()).toBe(1);
    expect((await queue.items())[0]!.state).toBe("done");
  });
});

describe("status() — the §5.2/§7 state query API", () => {
  it("aggregates blocked states (quota) and never schedules wakeups for blocked items", async () => {
    const t = await twoTabs();
    expect(t.a.queue.status().multiTab.mode).toBe("web-locks");

    const quotaFetch = new FetchMock(
      async () =>
        new Response(JSON.stringify({ error: { code: "payload_too_large", message: "quota" } }), {
          status: 413,
        }),
    );
    const queue2 = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: createMemoryStorage(),
      clock: t.clock,
      logger: new RecordingLogger(),
      fetchImpl: quotaFetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: new FakeLockProvider(), broadcast: null },
    });
    await queue2.enqueue({ kind: "document", file: makeBlob("big"), mime: "text/plain" });
    await settle();
    const status = queue2.status();
    expect(status.total).toBe(1);
    expect(status.byState.failed).toBe(1);
    expect(status.blocked).toHaveLength(1);
    expect(status.blocked[0]!.failure).toMatchObject({ class: "blocked", code: "quota" });
    expect(status.suspended).toBe(false);
    expect(status.disposed).toBe(false);
    expect(status.nextAttemptAt).toBeNull(); // blocked items schedule no wakeup (§5.5)
  });

  it("reports leading state, suspension, and the earliest pending retry (§5.5 wakeup surface)", async () => {
    const gate = gated201();
    const t = await twoTabs(gate.handler);
    await t.a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(t.a.queue.status().multiTab.leading).toBe(true); // mid-pass

    gate.releaseAll();
    await settle();
    expect(t.a.queue.status().multiTab.leading).toBe(false); // pass over

    // Force a retryable failure and a pending backoff on a second fixture.
    const failing = new FetchMock(async () => {
      throw new TypeError("offline");
    });
    const authorizer = new StubAuthorizer();
    const queue2 = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage: createMemoryStorage(),
      clock: t.clock,
      logger: new RecordingLogger(),
      fetchImpl: failing.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: new FakeLockProvider(), broadcast: null },
    });
    await queue2.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    const item = (await queue2.items())[0]!;
    expect(item.state).toBe("failed");
    const status = queue2.status();
    expect(status.nextAttemptAt).not.toBeNull();
    expect(status.nextAttemptAt!).toBeGreaterThan(t.clock.now() - 1);
    expect(t.clock.pendingCount()).toBeGreaterThanOrEqual(1); // wakeup armed

    queue2.suspend("signed out");
    expect(queue2.status().suspended).toBe(true);
    expect(queue2.status().suspendedReason).toBe("signed out");
    queue2.resume();
    expect(queue2.status().suspended).toBe(false);
  });
});

describe("default mirror channel scoping (E2-B3)", () => {
  // These use the REAL BroadcastChannel (Node ships an in-process one) with
  // the facade's default providers — the only suite exercising the default
  // mirror path end-to-end.
  it("two queues over the SAME storage adopt each other’s records (shared scope)", async () => {
    const storage = createMemoryStorage();
    const clock = new FakeClock();
    const make = async (): Promise<{
      queue: Awaited<ReturnType<typeof createOfflineQueue>>;
      fetch: FetchMock;
    }> => {
      const fetch = new FetchMock(success201());
      const queue = await createOfflineQueue({
        authorizer: new StubAuthorizer(),
        ownerKey: "household:42",
        storage,
        clock,
        logger: new RecordingLogger(),
        fetchImpl: fetch.impl,
        config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      });
      return { queue, fetch };
    };
    const a = await make();
    const b = await make();

    const view = await a.queue.enqueue({
      kind: "document",
      file: makeBlob("shared"),
      mime: "text/plain",
    });
    await settle();
    const bItem = (await b.queue.items()).find((i) => i.id === view.id);
    expect(bItem).toBeDefined(); // same storage → same channel → adopted
    expect(bItem!.state).toBe("done");
  });

  it("two queues over DIFFERENT storages never cross-adopt (scoped channels)", async () => {
    const clock = new FakeClock();
    const make = async (): Promise<{
      queue: Awaited<ReturnType<typeof createOfflineQueue>>;
      fetch: FetchMock;
    }> => {
      const fetch = new FetchMock(success201());
      const queue = await createOfflineQueue({
        authorizer: new StubAuthorizer(),
        ownerKey: "household:42",
        storage: createMemoryStorage(), // per-instance identity → its own channel
        clock,
        logger: new RecordingLogger(),
        fetchImpl: fetch.impl,
        config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      });
      return { queue, fetch };
    };
    const a = await make();
    const b = await make();

    const view = await a.queue.enqueue({
      kind: "document",
      file: makeBlob("private"),
      mime: "text/plain",
    });
    await settle();
    expect((await b.queue.items()).find((i) => i.id === view.id)).toBeUndefined(); // scoped away
    expect((await a.queue.items())[0]!.state).toBe("done"); // A drains its own queue regardless
    expect(b.fetch.callCount()).toBe(0); // and B never acted on A's record
  });
});

describe("default coordination DB scoping (R531-B4 — claims scoped by storage identity)", () => {
  /** One epoch-mode tab over the DEFAULT wiring (`locks: null`, coordination auto-created). */
  async function defaultEpochTab(opts: {
    storage: QueueStorage;
    clock: FakeClock;
    fetchHandler?: (input: URL, init: RequestInit) => Response | Promise<Response>;
  }): Promise<{ queue: OfflineQueue; authorizer: StubAuthorizer; fetch: FetchMock }> {
    const authorizer = new StubAuthorizer();
    const fetch = new FetchMock(opts.fetchHandler ?? success201());
    const queue = await createOfflineQueue({
      authorizer,
      ownerKey: "household:42",
      storage: opts.storage,
      clock: opts.clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
      providers: { locks: null }, // coordination + broadcast auto-created, scoped by storageId
    });
    return { queue, authorizer, fetch };
  }

  it("coordinationDbNameFor scopes by storage identity (absent → shared default)", () => {
    expect(coordinationDbNameFor("dokumenq-offline-app")).toBe(
      "dokumenq-offline-coord:dokumenq-offline-app",
    );
    expect(coordinationDbNameFor()).toBe("dokumenq-offline-coord:default");
  });

  it("two queues over DIFFERENT storages, default providers: each owns its claim — the second queue drains while the first's claim is held", async () => {
    const clock = new FakeClock();
    // A: failing network → its item ends in backoff and its claim stays held
    // (§7 drain-vs-idle) in ITS scoped coordination DB.
    const a = await defaultEpochTab({
      storage: createMemoryStorage(),
      clock,
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    // B: a DIFFERENT storage → a DIFFERENT scoped coordination DB.
    const b = await defaultEpochTab({ storage: createMemoryStorage(), clock });
    expect(a.queue.status().multiTab.mode).toBe("epoch"); // default coordination auto-created and usable
    expect(b.queue.status().multiTab.mode).toBe("epoch");

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await a.queue.items())[0]!.state).toBe("failed"); // backoff pending → claim held

    // The pre-fix failure this pins (R531-B4): one shared claim row, B reads
    // A's fresh claim and stands down for as long as A holds it (epoch
    // starvation). With scoped claims, B claims its own row and drains.
    await b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(b.authorizer.calls.length).toBe(1); // B acted — never starved
    expect((await b.queue.items())[0]!.state).toBe("done");
    expect(a.authorizer.calls.length).toBe(1); // A's own attempt only — no cross-action
  });

  it("two queues over the SAME storage, default providers: one shared claim row — the follower stands down and the leader drains both", async () => {
    const gate = gated201();
    const clock = new FakeClock();
    const storage = createMemoryStorage();
    const a = await defaultEpochTab({ storage, clock, fetchHandler: gate.handler });
    const b = await defaultEpochTab({ storage, clock });

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect(a.fetch.callCount()).toBe(1); // A mid-pass, claim held in the shared scoped DB

    await b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(b.authorizer.calls.length).toBe(0); // B stood down — same storage IS one queue scope

    gate.openDrain();
    await settle();
    await settle();
    expect(a.authorizer.calls.length).toBe(2); // A drained both (B's mirrored record adopted)
    expect((await b.queue.items()).map((i) => i.state)).toEqual(["done", "done"]);
  });

  it("the legacy shared claim stays reachable via the explicit override (transition path)", async () => {
    const clock = new FakeClock();
    const shared = createIndexedDbCoordinationStorage(); // legacy default: 'dokumenq-offline-coord'
    const make = async (
      fetchHandler: (input: URL, init: RequestInit) => Response | Promise<Response>,
    ): Promise<{ queue: OfflineQueue; authorizer: StubAuthorizer; fetch: FetchMock }> => {
      const authorizer = new StubAuthorizer();
      const fetch = new FetchMock(fetchHandler);
      const queue = await createOfflineQueue({
        authorizer,
        ownerKey: "household:42",
        storage: createMemoryStorage(), // deliberately DIFFERENT storages + one shared claim DB
        clock,
        logger: new RecordingLogger(),
        fetchImpl: fetch.impl,
        config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: NO_TRIGGERS },
        providers: { locks: null, coordination: shared, broadcast: null },
      });
      return { queue, authorizer, fetch };
    };
    const a = await make(async () => {
      throw new TypeError("offline");
    });
    const b = await make(success201());

    await a.queue.enqueue({ kind: "document", file: makeBlob("one"), mime: "text/plain" });
    await settle();
    expect((await a.queue.items())[0]!.state).toBe("failed"); // claim held

    // Deliberately shared (README §7): B reads A's fresh claim and stands
    // down — the multi-queue trap, now opt-in only.
    await b.queue.enqueue({ kind: "document", file: makeBlob("two"), mime: "text/plain" });
    await settle();
    expect(b.authorizer.calls.length).toBe(0);
    expect(b.fetch.callCount()).toBe(0);
  });
});

describe("coordination resolution + provider defaults", () => {
  it("prefers Web Locks, then the epoch fallback, then single-tab (§7.1 order)", async () => {
    const logger = new RecordingLogger();
    const clock = new FakeClock();
    const locksCoordinator = await resolveMultiTabCoordinator(
      new FakeLockProvider(),
      null,
      clock,
      logger,
    );
    expect(locksCoordinator.mode).toBe("web-locks");

    const coordination = new FakeCoordinationStorage();
    const epochCoordinator = await resolveMultiTabCoordinator(null, coordination, clock, logger);
    expect(epochCoordinator.mode).toBe("epoch");
    await epochCoordinator.release();

    const single = await resolveMultiTabCoordinator(null, null, clock, logger);
    expect(single.mode).toBe("single-tab");
    expect(logger.calls.some((c) => c.message === "multitab.single-tab")).toBe(true);
  });

  it("createDefaultLockProvider feature-detects navigator.locks (Node 26 ships an in-process one)", () => {
    const provider = createDefaultLockProvider();
    expect(provider).not.toBeNull();
  });

  it("an unavailable coordination store degrades to single-tab with a warning (§7.1)", async () => {
    const logger = new RecordingLogger();
    const broken: CoordinationStorage = {
      open: async () => {
        throw new Error("storage unavailable");
      },
      get: async () => null,
      compareAndSet: async () => false,
      removeIfHolder: async () => {},
      close: async () => {},
    };
    const coordinator = await resolveMultiTabCoordinator(null, broken, new FakeClock(), logger);
    expect(coordinator.mode).toBe("single-tab");
    expect(logger.calls.some((c) => c.message === "multitab.coordination-unavailable")).toBe(true);
  });
});
