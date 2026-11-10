//! Signed-PUT execution, integrity, idempotency (docs/OFFLINE-SYNC.md §2.1,
//! §5.1, §5.3, §6, §12; API.md §1.2/§3.3/§4.1/§7/§9.7).
//!
//! One attempt = one fresh `authorize()` immediately followed by one PUT.
//! Every signed URL is obtained fresh at sync time, lives in a local
//! variable for exactly one request, and is never persisted or logged (§2).
//!
//! Request options are pinned (§2.1, DESIGN.md §2.6): `credentials: 'omit'`,
//! `mode: 'cors'`, `redirect: 'error'`, `referrerPolicy: 'no-referrer'`, and
//! the URL must be same-origin with `config.baseUrl` before the request is
//! made. Headers are exactly `content-type` (the signed `t=`) and
//! `content-disposition` (§12); a host that needs anything else is outside
//! the §2 boundary.
//!
//! Integrity (§6): verification uses the 201 body's `sha256` — there is no
//! ETag on the upload path (API.md §3.3) and no post-upload HEAD without a
//! `get` signature (§5.4). A digest mismatch is permanent: corruption or an
//! engine bug — never re-upload.
//!
//! Reconcile (§5.1/§5.3, API.md §3.3 409 semantics): a `409 document_exists`
//! from the same app carries `error.existing {doc_id, size, sha256, mime}`;
//! digest equal → the item is committed (advance as if the 201 had arrived);
//! digest different → permanent conflict — same key, different bytes are
//! NEVER overwritten. A BARE 409 (no `existing`) is only ever cross-app
//! (API.md §3.3): the key is taken forever, so it is a permanent conflict —
//! discard and re-capture with a new UUID (§5.1).
//!
//! The uniform 404 (§1.3) is AMBIGUOUS — it is also the expired/tampered-
//! signature answer — so it triggers one fresh authorize + one immediate
//! retry, then classifies retryable(network). It is never permanent and
//! never read as "the document is gone" (§5.3).

import type { Authorizer, QueueFailure, QueueItem } from "./types.ts";
import { IdentityMismatchError } from "./types.ts";

/**
 * Server media-type allowlist (API.md §9.7): only these declarations are
 * accepted; aliases normalize; everything else is a 415 before the body is
 * read. HEIC is NOT on it — iOS picks must be transcoded host-side (§12).
 */
export const MEDIA_ALLOWLIST: ReadonlySet<string> = new Set([
  "image/jpeg",
  "image/png",
  "image/gif",
  "image/webp",
  "application/pdf",
  "application/zip",
  "text/plain",
  "application/octet-stream",
]);

/** Normalize a declared mime: trim, lowercase, strip parameters, `image/jpg` → `image/jpeg` (API.md §9.7). */
export function normalizeMime(raw: string): string {
  const base = raw.trim().toLowerCase().split(";")[0]?.trim() ?? "";
  if (base === "image/jpg") return "image/jpeg";
  return base;
}

export function isAllowedMime(mime: string): boolean {
  return MEDIA_ALLOWLIST.has(mime);
}

/**
 * §12 — ASCII-sanitized basename for Content-Disposition (M1 does not parse
 * RFC 5987; the human-readable name stays in the host's metadata). Returns
 * null when nothing survives: the request omits the header and the server
 * falls back to `upload.bin`.
 */
export function sanitizeFilename(raw: string): string | null {
  const base = raw.split(/[\\/]/).pop() ?? "";
  let safe = "";
  for (const ch of base) {
    const code = ch.charCodeAt(0);
    if (code < 32 || code > 126 || ch === '"' || ch === "\\") continue;
    safe += ch;
  }
  safe = safe.trim();
  if (safe.length === 0) return null;
  return safe.length > 128 ? safe.slice(0, 128) : safe;
}

export type AttemptOutcome =
  | { kind: "committed"; serverDocId: string; via: "201" | "409-reconcile" }
  | { kind: "failed"; failure: QueueFailure };

function fail(
  class_: QueueFailure["class"],
  code: QueueFailure["code"],
  message: string,
  retryAfter?: number,
): AttemptOutcome {
  return {
    kind: "failed",
    failure:
      retryAfter === undefined
        ? { class: class_, code, message }
        : { class: class_, code, message, retryAfter },
  };
}

/**
 * Redact and cap a message destined for the persisted `failure` field: the
 * engine never persists or logs URLs (they carry a live signature, §10) and
 * must not launder a host-side credential into the record via an error
 * string.
 */
export function safeErrorMessage(err: unknown): string {
  let text: string;
  if (err instanceof Error) text = err.message;
  else if (typeof err === "string") text = err;
  else text = String(err);
  return text.replace(/https?:\/\/\S+/gi, "[url]").slice(0, 200);
}

function isIdentityMismatch(err: unknown): boolean {
  return (
    err instanceof IdentityMismatchError ||
    (err instanceof Error && err.name === "IdentityMismatchError")
  );
}

interface ErrorBody {
  code?: unknown;
  message?: unknown;
  existing?: unknown;
}

/** Tolerant typed-envelope parse (API.md §7); the rate limiter answers a bare string body (API.md §6). */
function parseErrorBody(raw: string): ErrorBody | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      "error" in (parsed as Record<string, unknown>)
    ) {
      const error = (parsed as Record<string, unknown>)["error"];
      if (error !== null && typeof error === "object") return error as ErrorBody;
      return null; // e.g. {"error":"rate limit exceeded"} — no typed envelope
    }
    return null;
  } catch {
    return null;
  }
}

export interface ExecuteAttemptArgs {
  item: Pick<
    QueueItem,
    "id" | "ownerKey" | "mime" | "filename" | "sha256" | "bytes" | "serverDocId"
  >;
  bytes: ArrayBuffer;
  authorizer: Authorizer;
  /** Same-origin anchor for every signed URL (§2.1). */
  baseUrl: URL;
  uploadTimeoutMs: number;
  clock: { setTimeout(h: () => void, ms: number): unknown; clearTimeout(h: unknown): void };
  fetchImpl: typeof fetch;
  /** Called the moment authorize returns — the engine persists the `preparing → uploading` transition (§5.2). */
  onAuthorized: (docId: string) => Promise<void> | void;
}

/**
 * Run one attempt: authorize → same-origin check → PUT → classify per §5.3.
 * A 404 consumes exactly one fresh authorize + immediate retry (§5.3).
 */
export async function executeUploadAttempt(args: ExecuteAttemptArgs): Promise<AttemptOutcome> {
  const { item, authorizer, baseUrl, uploadTimeoutMs, clock, onAuthorized } = args;

  if (item.sha256 === null) {
    // Unreachable via the engine (enqueue computes/records the digest) — defensive.
    return fail("permanent", "schema", "item has no recorded sha256");
  }

  // §5.3 404 row: one fresh authorize + one immediate retry, then the outcome
  // of the retried PUT classifies normally.
  let refreshed = false;
  // Previous attempts' docId (§2.1/§5.1): the docId the URL targets must not
  // CHANGE between attempts — a change means the prior outcome is unknown.
  let authorizedDocId: string | null = item.serverDocId ?? null;

  for (;;) {
    // Mint is per attempt (§2.1): authorize immediately before the PUT.
    let url: string;
    let docId: string;
    try {
      const minted = await withTimeout(
        authorizer.authorize({
          method: "PUT",
          docId: item.id,
          ownerKey: item.ownerKey,
          size: item.bytes,
          mime: item.mime,
          sha256: item.sha256,
        }),
        uploadTimeoutMs,
        "authorize timed out",
        clock,
      );
      url = minted.url;
      docId = minted.docId;
    } catch (err) {
      if (isIdentityMismatch(err)) {
        // §7.2 — host fail-closed on ownerKey mismatch: never uploads.
        return fail("blocked", "identity", safeErrorMessage(err));
      }
      // Transport/host failure of the mint itself: retryable with backoff.
      // (A genuine quota answer at authorize is the server's 413 — observed
      // on the PUT phase per §5.6's phase-discriminator rule.)
      return fail("retryable", "network", `authorize failed: ${safeErrorMessage(err)}`);
    }

    // §2.1 — the URL must be same-origin with config.baseUrl BEFORE the
    // request is made; anything else would carry a live capability elsewhere.
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      return fail(
        "permanent",
        "origin-mismatch",
        "authorizer returned an unparseable signed URL; refusing to send",
      );
    }
    if (target.origin !== baseUrl.origin) {
      return fail(
        "permanent",
        "origin-mismatch",
        `signed URL origin does not match config.baseUrl (${baseUrl.origin}); refusing to send`,
      );
    }

    if (authorizedDocId !== null && docId !== authorizedDocId) {
      // §5.1 option (ii) semantics / contract guard: the document id the URL
      // targets changed between attempts, so the previous attempt's outcome
      // is unknown → blocked(reconcile), never a silent second document.
      return fail(
        "blocked",
        "reconcile-required",
        "authorizer returned a different docId than the previous attempt; the prior outcome is unknown (§5.1)",
      );
    }
    authorizedDocId = docId;
    await onAuthorized(docId);

    const outcome = await putOnce({ ...args, url: target, authorizedDocId });
    if (outcome !== REFRESH_404) return outcome;
    if (refreshed) {
      // Second 404 after a fresh authorize: network/expired-signature class.
      // NEVER permanent, and never "the doc is gone" (§5.3).
      return fail(
        "retryable",
        "network",
        "signed PUT rejected twice, including after a fresh authorize (uniform 404, §1.3)",
      );
    }
    refreshed = true;
  }
}

/** Internal sentinel: the PUT answered the uniform 404 (§1.3) — the loop refreshes once. Never returned to the engine. */
const REFRESH_404 = Symbol("refresh-404");

async function putOnce(
  args: Omit<ExecuteAttemptArgs, "url" | "authorizedDocId"> & { url: URL; authorizedDocId: string },
): Promise<AttemptOutcome | typeof REFRESH_404> {
  const { item, bytes, url, authorizedDocId, fetchImpl, uploadTimeoutMs, clock } = args;

  // §2.1 — exactly these headers, derived from the item. `filename` was
  // already ASCII-sanitized at enqueue (§12); when absent the header is
  // omitted and the server falls back to `upload.bin` (API.md §3.3).
  const headers: Record<string, string> = { "content-type": item.mime };
  if (item.filename !== null) {
    headers["content-disposition"] = `attachment; filename="${item.filename}"`;
  }

  const controller = new AbortController();
  const timer = clock.setTimeout(() => controller.abort(), uploadTimeoutMs);
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "PUT",
      mode: "cors",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      headers,
      body: bytes,
      signal: controller.signal,
    });
  } catch (err) {
    // §5.3: a thrown fetch is NOT proof of offline — retryable(network).
    // Includes the CORS-preflight TypeError (§12: a missing allowlist origin
    // is an operator-visible prerequisite) and our own attempt timeout.
    const timedOut = controller.signal.aborted;
    return fail(
      "retryable",
      "network",
      timedOut
        ? "signed PUT timed out; reconciles safely on retry (§5.1)"
        : `signed PUT failed: ${safeErrorMessage(err)}`,
    );
  } finally {
    clock.clearTimeout(timer);
  }

  // §5.3: an opaque/no-CORS response is retryable(network).
  if (response.status === 0 || response.type === "opaque") {
    return fail("retryable", "network", "opaque response from signed PUT (no-CORS)");
  }

  if (response.status === 404) return REFRESH_404;

  return interpretResponse(response, item.sha256 ?? "", authorizedDocId);
}

async function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  message: string,
  clock: ExecuteAttemptArgs["clock"],
): Promise<T> {
  let timer: unknown;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = clock.setTimeout(() => reject(new Error(message)), ms);
      }),
    ]);
  } finally {
    clock.clearTimeout(timer);
  }
}

/**
 * §5.3 — the status→failure table for a signed PUT, plus the §6 integrity
 * check against the 201 body and the §5.1 reconcile decision for 409.
 */
export async function interpretResponse(
  response: Response,
  itemSha256: string,
  authorizedDocId: string,
): Promise<AttemptOutcome> {
  const status = response.status;

  if (status === 201) {
    return interpretCommitted(response, itemSha256, authorizedDocId);
  }

  const rawBody = await readBody(response);
  const errorBody = rawBody === null ? null : parseErrorBody(rawBody);
  const serverMessage =
    errorBody && typeof errorBody["message"] === "string"
      ? safeErrorMessage(errorBody["message"])
      : "";
  const describe = `signed PUT answered ${status}${errorBody && typeof errorBody["code"] === "string" ? ` ${errorBody["code"]}` : ""}${serverMessage !== "" ? `: ${serverMessage}` : ""}`;

  switch (status) {
    case 400:
      // §5.3 — digest/size field, malformed intent: retrying cannot change the answer.
      return fail("permanent", "bad-request", describe);
    case 409: {
      // §5.1/§5.3 reconcile — see module docs. A bare 409 is cross-app (API.md §3.3).
      const existing = errorBody?.["existing"];
      if (existing !== null && typeof existing === "object") {
        const row = existing as Record<string, unknown>;
        const existingSha = typeof row["sha256"] === "string" ? row["sha256"].toLowerCase() : null;
        if (existingSha !== null && existingSha === itemSha256) {
          // Digest match = already-synced (API.md §3.3): advance as if the 201 had arrived.
          return { kind: "committed", serverDocId: authorizedDocId, via: "409-reconcile" };
        }
        if (existingSha !== null) {
          return fail(
            "permanent",
            "conflict",
            "409 reconcile: the existing document holds different bytes; same key is never overwritten (§5.3)",
          );
        }
        return fail(
          "permanent",
          "conflict",
          "409 reconcile: existing payload without a sha256; refusing to overwrite",
        );
      }
      return fail(
        "permanent",
        "conflict",
        "bare 409 without an existing payload: cross-app key collision (API.md §3.3); discard and re-capture with a new id (§5.1)",
      );
    }
    case 413:
      // §5.6 — the cap was checked locally at enqueue, so a 413 here is
      // aggregate quota: recoverable, blocked(quota), never permanent.
      return fail("blocked", "quota", describe);
    case 415:
      // §5.3 — descriptor cannot be satisfied by retrying.
      return fail("permanent", "unsupported-media-type", describe);
    case 429: {
      // §5.3 — Retry-After must be honoured (≥ 1 s) and wins over the curve (§5.5).
      const retryAfterHeader = response.headers.get("retry-after");
      const seconds = Math.max(1, parseRetryAfter(retryAfterHeader));
      return fail("retryable", "rate-limited", describe, seconds);
    }
    default:
      if (status >= 500) {
        // §5.3 — disk watermark / audit-write failure are transient.
        return fail("retryable", "server", describe);
      }
      if (status === 404) {
        // Handled by the refresh loop in executeUploadAttempt; reaching here
        // means a second 404 on the same attempt — classified there.
        return fail("retryable", "network", "signed PUT rejected (uniform 404, §1.3)");
      }
      // Any other status is contract drift: conservative retryable(server),
      // re-examined next attempt rather than mis-classified.
      return fail("retryable", "server", describe);
  }
}

async function interpretCommitted(
  response: Response,
  itemSha256: string,
  authorizedDocId: string,
): Promise<AttemptOutcome> {
  let body: Record<string, unknown> | null = null;
  try {
    const parsed: unknown = await response.json();
    if (parsed !== null && typeof parsed === "object") body = parsed as Record<string, unknown>;
  } catch {
    body = null;
  }

  const responseSha = typeof body?.["sha256"] === "string" ? body["sha256"].toLowerCase() : null;
  const responseDocId = typeof body?.["doc_id"] === "string" ? body["doc_id"] : null;

  if (responseSha === null) {
    // §6 verification uses the 201 body. An unparseable success cannot be
    // verified yet, but the bytes are almost certainly in (the server
    // verifies the signed `s=` at completion, API.md §3.3 step 14): the
    // SAFE next step is one more attempt, which reconciles through the 409
    // payload (digest match → committed) — exactly-once-preserving, no
    // duplicate. Classified retryable(server).
    return fail(
      "retryable",
      "server",
      "201 body unparseable; verification deferred to the next attempt via 409 reconcile (§6)",
    );
  }
  if (responseSha !== itemSha256) {
    // §6 — corruption or an engine bug; never re-upload (§5.3).
    return fail(
      "permanent",
      "sha256-mismatch",
      "201 sha256 differs from the item digest (§6); never re-upload",
    );
  }
  if (responseDocId !== null && responseDocId !== authorizedDocId) {
    return fail(
      "permanent",
      "conflict",
      `201 targets doc_id ${responseDocId} but the authorized URL targets ${authorizedDocId}; refusing to record`,
    );
  }
  return { kind: "committed", serverDocId: authorizedDocId, via: "201" };
}

async function readBody(response: Response): Promise<string | null> {
  try {
    return await response.text();
  } catch {
    return null;
  }
}

function parseRetryAfter(header: string | null): number {
  if (header === null) return 1;
  const seconds = Number.parseInt(header.trim(), 10);
  if (!Number.isFinite(seconds) || seconds < 1) return 1;
  return seconds;
}

/** §6 — WebCrypto sha256, lowercase hex (the signed `s=` and the 201 body's format). */
export async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (const byte of view) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
