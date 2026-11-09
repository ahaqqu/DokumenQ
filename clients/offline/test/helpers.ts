// Shared test fixtures: fake clock, stub authorizer, fetch mock, queue factory.
// All fixtures are synthetic — no real credentials or secrets ever appear in
// tests (AGENTS.md secrets discipline; the "SECRETMAC"/"token-xyz" strings in
// here exist to be DETECTED by the leak-scan invariant tests).
import type {
  AuthorizeOp,
  Authorizer,
  Clock,
  Logger,
  OfflineQueue,
  OfflineQueueHooks,
  QueueStorage,
  StateChange,
} from '../src/types.ts';
import { createOfflineQueue } from '../src/index.ts';
import { createMemoryStorage } from '../src/queue.ts';

export const BASE = 'https://dokumenq.example.test';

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
    this.calls.push({ level: 'debug', message, fields });
  }
  info(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: 'info', message, fields });
  }
  warn(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: 'warn', message, fields });
  }
  error(message: string, fields: Record<string, unknown> = {}): void {
    this.calls.push({ level: 'error', message, fields });
  }
}

/** A signed-PUT URL that LOOKS real: query carries the signature material the engine must never persist. */
export function signedPutUrl(docId: string): string {
  return `${BASE}/v1/o/${docId}?k=k1&m=put&e=1700000100&a=app_x&u=0123abcd0123abcd&z=99&t=application/pdf&s=aa&mac=SECRETMAC`;
}

export class StubAuthorizer implements Authorizer {
  readonly calls: AuthorizeOp[] = [];
  respond?:
    | ((op: AuthorizeOp, callIndex: number) => Promise<{ url: string; docId: string }> | { url: string; docId: string })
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

export class FetchMock {
  readonly calls: RecordedFetchCall[] = [];
  constructor(
    private readonly handler: (input: URL, init: RequestInit, callIndex: number) => Response | Promise<Response>,
  ) {}

  readonly impl = async (input: URL | RequestInfo, init?: RequestInit): Promise<Response> => {
    this.calls.push({ url: String(input), init: init ?? {} });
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

export function jsonResponse(status: number, payload: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

/** Opaque/no-CORS response (§5.3) — Response cannot be constructed with status 0, so fake it. */
export function opaqueResponse(): Response {
  return {
    status: 0,
    type: 'opaque',
    headers: new Headers(),
    text: async () => '',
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
  return new Blob([content as BlobPart], { type: 'application/octet-stream' });
}

export interface TestQueueOptions {
  authorizer?: StubAuthorizer;
  fetchHandler?: (input: URL, init: RequestInit, callIndex: number) => Response | Promise<Response>;
  storage?: QueueStorage;
  clock?: FakeClock;
  hooks?: OfflineQueueHooks;
  ownerKey?: string;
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
  const queue = await createOfflineQueue({
    authorizer,
    ownerKey: options.ownerKey ?? 'household:42',
    storage,
    clock,
    logger,
    hooks: options.hooks,
    fetchImpl: fetch.impl,
    config: testConfig(options),
  });
  queue.onStateChange((change) => events.push(change));
  return { queue, authorizer, fetch, clock, storage, events, logger };
}

/**
 * A second engine instance over the SAME storage (the "reopen after a crash /
 * deploy" path). Loaded records come from storage, not from engine A's cache.
 */
export async function reopenQueue(
  t: Pick<TestQueue, 'storage' | 'clock' | 'logger' | 'authorizer' | 'fetch'>,
  options: Partial<TestQueueOptions> = {},
): Promise<OfflineQueue> {
  const authorizer = options.authorizer ?? t.authorizer;
  const fetch = options.fetchHandler === undefined ? t.fetch : new FetchMock(options.fetchHandler);
  return createOfflineQueue({
    authorizer,
    ownerKey: options.ownerKey ?? 'household:42',
    storage: t.storage,
    clock: options.clock ?? t.clock,
    logger: t.logger,
    hooks: options.hooks,
    fetchImpl: fetch.impl,
    config: testConfig({ ...options, fetchHandler: options.fetchHandler }),
  });
}

/** Default success handler: 201 with the CORRECT sha256 for the uploaded body. */
export function success201(overrides?: Partial<{ docId: string; sha256: string; size: number; mime: string }>) {
  return async (input: URL, init: RequestInit): Promise<Response> => {
    const body = init.body instanceof ArrayBuffer ? new Uint8Array(init.body) : new Uint8Array(0);
    const { sha256Hex } = await import('../src/upload.ts');
    const digest = overrides?.sha256 ?? (await sha256Hex(body.buffer as ArrayBuffer));
    // API.md §3.3 — the 201 body's doc_id is THE ULID FROM THE URL PATH.
    return jsonResponse(201, {
      doc_id: overrides?.docId ?? decodeURIComponent(new URL(input).pathname.split('/').pop() ?? ''),
      sha256: digest,
      size: overrides?.size ?? body.byteLength,
      mime: overrides?.mime ?? 'application/pdf',
    });
  };
}
