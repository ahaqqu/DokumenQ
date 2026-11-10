// Shared test fixtures: fake clock, stub authorizer, fetch mock, queue factory.
// All fixtures are synthetic — no real credentials or secrets ever appear in
// tests (AGENTS.md secrets discipline; the "SECRETMAC"/"token-xyz" strings in
// here exist to be DETECTED by the leak-scan invariant tests).
import type {
  AuthorizeOp,
  Authorizer,
  BroadcastProvider,
  ClaimRecord,
  Clock,
  CoordinationStorage,
  LockProvider,
  Logger,
  MirrorMessage,
  OfflineQueue,
  OfflineQueueHooks,
  QueueStorage,
  StateChange,
} from "../src/types.ts";
import { createOfflineQueue } from "../src/index.ts";
import type { OfflineQueueProviders } from "../src/index.ts";
import type { MigrationStep } from "../src/version.ts";
import { createMemoryStorage } from "../src/queue.ts";

export const BASE = "https://dokumenq.example.test";

/** Deterministic clock with a manual timer queue (§3 injectable clock). */
export class FakeClock implements Clock {
  private t = 1_700_000_000_000;
  private seq = 0;
  private timers = new Map<number, { at: number; fn: () => void }>();

  now(): number {
    return this.t;
  }

  setTimeout(handler: () => void, timeoutMs: number): unknown {
    const id = ++this.seq;
    this.timers.set(id, { at: this.t + Math.max(0, timeoutMs), fn: handler });
    return id;
  }

  clearTimeout(handle: unknown): void {
    this.timers.delete(handle as number);
  }

  /** Fire every timer due within the next `ms` (in order), then move the clock. */
  advance(ms: number): void {
    const target = this.t + ms;
    for (;;) {
      const due = [...this.timers.entries()]
        .filter(([, timer]) => timer.at <= target)
        .sort((a, b) => a[1].at - b[1].at || a[0] - b[0]);
      if (due.length === 0) break;
      const [id, timer] = due[0]!;
      this.timers.delete(id);
      this.t = Math.max(this.t, timer.at);
      timer.fn();
    }
    this.t = target;
  }

  pendingCount(): number {
    return this.timers.size;
  }
}

/** Recording logger — leak-scan assertions run over every captured call (§10). */
export class RecordingLogger implements Logger {
  readonly calls: Array<{ level: string; message: string; fields: Record<string, unknown> }> = [];
  debug(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: "debug", message, fields });
  }
  info(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: "info", message, fields });
  }
  warn(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: "warn", message, fields });
  }
  error(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: "error", message, fields });
  }
}

/** A signed-PUT URL that LOOKS real: query carries the signature material the engine must never persist. */
export function signedPutUrl(docId: string): string {
  return `${BASE}/v1/o/${docId}?k=k1&m=put&e=1700000100&a=app_x&u=0123abcd0123abcd&z=99&t=application/pdf&s=aa&mac=SECRETMAC`;
}

export class StubAuthorizer implements Authorizer {
  readonly calls: AuthorizeOp[] = [];
  respond?:
    | ((
        op: AuthorizeOp,
        callIndex: number,
      ) => Promise<{ url: string; docId: string }> | { url: string; docId: string })
    | null;

  constructor(respond?: typeof StubAuthorizer.prototype.respond) {
    this.respond = respond;
  }

  async authorize(op: AuthorizeOp): Promise<{ url: string; docId: string }> {
    this.calls.push({ ...op });
    if (this.respond === null || this.respond === undefined) {
      return { url: signedPutUrl(op.docId), docId: op.docId };
    }
    return await this.respond(op, this.calls.length - 1);
  }
}

export interface RecordedFetchCall {
  url: string;
  init: RequestInit;
}

/**
 * The fetch contract's first argument is `URL | RequestInfo`, and `Request`
 * stringifies to "[object Request]" — normalize explicitly so a recorded URL
 * is always the real one (no Object#toString guessing).
 */
export function requestUrl(input: URL | RequestInfo): string {
  if (input instanceof URL) return input.href;
  if (input instanceof Request) return input.url;
  return input;
}

export class FetchMock {
  readonly calls: RecordedFetchCall[] = [];
  constructor(
    private readonly handler: (
      input: URL,
      init: RequestInit,
      callIndex: number,
    ) => Response | Promise<Response>,
  ) {}

  readonly impl = async (input: URL | RequestInfo, init?: RequestInit): Promise<Response> => {
    this.calls.push({ url: requestUrl(input), init: init ?? {} });
    return await this.handler(input as URL, init ?? {}, this.calls.length - 1);
  };

  callCount(): number {
    return this.calls.length;
  }

  async body(callIndex: number): Promise<ArrayBuffer> {
    const body = this.calls[callIndex]?.init.body;
    if (body instanceof ArrayBuffer) return body;
    throw new Error(`call ${callIndex} has no ArrayBuffer body`);
  }
}

export function jsonResponse(
  status: number,
  payload: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

/** Opaque/no-CORS response (§5.3) — Response cannot be constructed with status 0, so fake it. */
export function opaqueResponse(): Response {
  return {
    status: 0,
    type: "opaque",
    headers: new Headers(),
    text: async () => "",
  } as unknown as Response;
}

/**
 * Flush every pending promise chain (fake storage + fake fetch are all
 * in-memory). Real 1 ms yields — not bare setImmediate rounds — because the
 * engine's WebCrypto digest completes on the libuv threadpool, and under
 * parallel-worker load its completion lands in a later poll phase than
 * zero-cost immediate rounds.
 */
export async function settle(rounds = 40): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
}

export function makeBlob(content: string | Uint8Array): Blob {
  return new Blob([content as BlobPart], { type: "application/octet-stream" });
}

// ---------------------------------------------------------------------------
// E2 provider fakes (docs/OFFLINE-SYNC.md §7.1 — injectable seams)
// ---------------------------------------------------------------------------

/**
 * §7.1 Web Locks fake. Exclusive per name within the registry it was given;
 * a contended `tryRun` resolves false WITHOUT running the body (the §7.1
 * follower stand-down). Pass a shared `held` map to coordinate several
 * instances ("tabs"); omit it for an isolated per-queue registry.
 */
export class FakeLockProvider implements LockProvider {
  private readonly held: Map<string, true>;
  /** Names whose body is currently executing (for claim assertions). */
  private readonly active = new Set<string>();
  /** Every name ever acquired, in acquisition order (for per-item claim assertions). */
  readonly acquisitions: string[] = [];

  constructor(shared?: Map<string, true>) {
    this.held = shared ?? new Map();
  }

  async tryRun(name: string, body: () => Promise<void>): Promise<boolean> {
    if (this.held.has(name)) return false;
    this.held.set(name, true);
    this.active.add(name);
    this.acquisitions.push(name);
    try {
      await body();
      return true;
    } finally {
      this.active.delete(name);
      this.held.delete(name);
    }
  }

  isActive(name: string): boolean {
    return this.active.has(name);
  }
}

/**
 * §7.1 BroadcastChannel fake. Delivery is ASYNC (a microtask, like the
 * platform's message task) and never echoes to the poster (platform
 * guarantee). Pass a shared `bus` to wire several providers into one
 * "origin"; omit it for an isolated channel.
 */
export class FakeBroadcastProvider implements BroadcastProvider {
  private readonly handlers = new Set<(message: MirrorMessage) => void>();
  private readonly bus: Set<FakeBroadcastProvider>;
  readonly posted: MirrorMessage[] = [];

  constructor(bus?: Set<FakeBroadcastProvider>) {
    this.bus = bus ?? new Set();
    this.bus.add(this); // shared bus: register this provider as a bus member
  }

  post(message: MirrorMessage): void {
    this.posted.push(message);
    // Deliver on a microtask: BroadcastChannel message events never run
    // synchronously inside the poster's stack — the enqueuer's own kick must
    // win the election race before adopters react.
    for (const provider of this.bus) {
      if (provider === this) continue; // the poster never receives its own message
      // Handlers may unsubscribe themselves while we dispatch — snapshot first.
      // oxlint-disable-next-line unicorn/no-useless-spread
      for (const handler of [...provider.handlers]) {
        queueMicrotask(() => handler(message));
      }
    }
  }

  subscribe(handler: (message: MirrorMessage) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }
}

/** §7.1 no-Web-Locks fallback storage fake: atomic in-memory CAS. */
export class FakeCoordinationStorage implements CoordinationStorage {
  private record: ClaimRecord | null = null;
  /** CAS attempts, for contention assertions. */
  casAttempts = 0;
  /** Every SUCCESSFUL CAS write, in order (for takeover/epoch assertions). */
  readonly successfulWrites: ClaimRecord[] = [];

  async open(): Promise<void> {}
  async get(_key: string): Promise<ClaimRecord | null> {
    return this.record === null ? null : { ...this.record };
  }
  async compareAndSet(
    _key: string,
    expectedEpoch: number | null,
    next: ClaimRecord,
  ): Promise<boolean> {
    this.casAttempts++;
    const current = this.record === null ? null : this.record.epoch;
    if (current !== expectedEpoch) return false;
    this.record = { ...next };
    this.successfulWrites.push({ ...next });
    return true;
  }
  async removeIfHolder(_key: string, holder: string): Promise<void> {
    if (this.record !== null && this.record.holder === holder) this.record = null;
  }
  async close(): Promise<void> {}
}

/**
 * Provider defaults for engine tests: isolated per-queue Web Locks + mirror,
 * all page triggers disabled. E1 flows (each queue acts on its own storage)
 * keep their exact semantics; E2 coordination tests construct their own
 * SHARED fakes explicitly.
 */
export function testProviders(): {
  locks: FakeLockProvider;
  broadcast: FakeBroadcastProvider;
} {
  return {
    locks: new FakeLockProvider(),
    broadcast: new FakeBroadcastProvider(),
  };
}

export interface TestQueueOptions {
  authorizer?: StubAuthorizer;
  fetchHandler?: (input: URL, init: RequestInit, callIndex: number) => Response | Promise<Response>;
  storage?: QueueStorage;
  clock?: FakeClock;
  hooks?: OfflineQueueHooks;
  ownerKey?: string;
  providers?: OfflineQueueProviders;
  /** E3 (§9) test seam — synthetic migration steps; production tests omit it. */
  migrations?: Readonly<Record<number, MigrationStep>>;
  config?: Partial<{
    baseUrl: string;
    maxUploadBytes: number;
    maxAttempts: number;
    backoffBaseMs: number;
    backoffMaxMs: number;
    commitTimeoutMs: number;
    doneSettleMs: number;
    uploadTimeoutMs: number;
    random: () => number;
    triggers: Partial<{
      syncOnOpen: boolean;
      syncOnReconnect: boolean;
      visibilityCooldownMs: number;
    }>;
  }>;
}

export interface TestQueue {
  queue: OfflineQueue;
  authorizer: StubAuthorizer;
  fetch: FetchMock;
  clock: FakeClock;
  storage: QueueStorage;
  events: StateChange[];
  logger: RecordingLogger;
  locks: FakeLockProvider;
  broadcast: FakeBroadcastProvider;
}

function testConfig(options: TestQueueOptions) {
  return {
    baseUrl: options.config?.baseUrl ?? BASE,
    maxUploadBytes: options.config?.maxUploadBytes ?? 10_000,
    maxAttempts: options.config?.maxAttempts ?? 8,
    backoff: {
      baseMs: options.config?.backoffBaseMs ?? 100,
      maxMs: options.config?.backoffMaxMs ?? 2_000,
    },
    commitTimeoutMs: options.config?.commitTimeoutMs ?? 5_000,
    doneSettleMs: options.config?.doneSettleMs ?? 0,
    uploadTimeoutMs: options.config?.uploadTimeoutMs ?? 5_000,
    random: options.config?.random ?? (() => 0.5),
    // E2 — page triggers off by default so explicit sync() calls stay the
    // only drain source (E1 test semantics); trigger tests opt back in.
    triggers: {
      syncOnOpen: false,
      syncOnReconnect: false,
      visibilityCooldownMs: 0,
      ...options.config?.triggers,
    },
  };
}

/** The standard E1 test queue: memory storage, deterministic clock, jittered by a fixed seed. */
export async function testQueue(options: TestQueueOptions = {}): Promise<TestQueue> {
  const clock = options.clock ?? new FakeClock();
  const authorizer = options.authorizer ?? new StubAuthorizer();
  const fetch = new FetchMock(options.fetchHandler ?? success201());
  const storage = options.storage ?? createMemoryStorage();
  const events: StateChange[] = [];
  const logger = new RecordingLogger();
  const { locks, broadcast } = testProviders();
  const queue = await createOfflineQueue({
    authorizer,
    ownerKey: options.ownerKey ?? "household:42",
    storage,
    clock,
    logger,
    hooks: options.hooks,
    fetchImpl: fetch.impl,
    migrations: options.migrations,
    config: testConfig(options),
    providers: {
      locks,
      broadcast,
      backgroundSync: null,
      connectivity: null,
      visibility: null,
      serviceWorkerWake: null,
      ...options.providers,
    },
  });
  queue.onStateChange((change) => events.push(change));
  return { queue, authorizer, fetch, clock, storage, events, logger, locks, broadcast };
}

/**
 * A second engine instance over the SAME storage (the "reopen after a crash /
 * deploy" path). Loaded records come from storage, not from engine A's cache.
 * It gets its OWN isolated lock registry and mirror channel: the reopen path
 * under test here is the single-instance recovery semantics, NOT multi-tab
 * coordination (the E2 multi-tab suites build shared fakes explicitly).
 */
export async function reopenQueue(
  t: Pick<TestQueue, "storage" | "clock" | "logger" | "authorizer" | "fetch">,
  options: Partial<TestQueueOptions> = {},
): Promise<OfflineQueue> {
  const authorizer = options.authorizer ?? t.authorizer;
  const fetch = options.fetchHandler === undefined ? t.fetch : new FetchMock(options.fetchHandler);
  const { locks, broadcast } = testProviders();
  return createOfflineQueue({
    authorizer,
    ownerKey: options.ownerKey ?? "household:42",
    storage: options.storage ?? t.storage,
    clock: options.clock ?? t.clock,
    logger: t.logger,
    hooks: options.hooks,
    fetchImpl: fetch.impl,
    migrations: options.migrations,
    config: testConfig({ ...options, fetchHandler: options.fetchHandler }),
    providers: {
      locks,
      broadcast,
      backgroundSync: null,
      connectivity: null,
      visibility: null,
      serviceWorkerWake: null,
      ...options.providers,
    },
  });
}

/** Default success handler: 201 with the CORRECT sha256 for the uploaded body. */
export function success201(
  overrides?: Partial<{ docId: string; sha256: string; size: number; mime: string }>,
) {
  return async (input: URL, init: RequestInit): Promise<Response> => {
    const body = init.body instanceof ArrayBuffer ? new Uint8Array(init.body) : new Uint8Array(0);
    const { sha256Hex } = await import("../src/upload.ts");
    const digest = overrides?.sha256 ?? (await sha256Hex(body.buffer as ArrayBuffer));
    // API.md §3.3 — the 201 body's doc_id is THE ULID FROM THE URL PATH.
    return jsonResponse(201, {
      doc_id:
        overrides?.docId ?? decodeURIComponent(new URL(input).pathname.split("/").pop() ?? ""),
      sha256: digest,
      size: overrides?.size ?? body.byteLength,
      mime: overrides?.mime ?? "application/pdf",
    });
  };
}
