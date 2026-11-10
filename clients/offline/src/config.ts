//! Config validation (docs/OFFLINE-SYNC.md §3 config sketch, §2 boundary).
//!
//! §2 is the non-negotiable boundary: the engine NEVER holds app tokens,
//! credentials, or pre-signed URLs. A config carrying credential-shaped keys
//! or values fails loudly at construction — before any storage is opened and
//! before any request can be made. The config key set is closed: unknown keys
//! are rejected rather than ignored, so a host cannot sneak
//! `appToken`/`authorization` past validation and hope the engine ignores it.

import type { Clock, Logger } from "./types.ts";

/** §3 — `config: { baseUrl, maxUploadBytes, maxAttempts?, backoff?, concurrency? }`. */
export interface OfflineQueueConfig {
  /**
   * The DokumenQ base URL (e.g. https://dokumenq.ahaqqu.com). Only its
   * ORIGIN is used: every signed URL the Authorizer returns must be
   * same-origin with this (§2.1) before the engine sends anything.
   */
  baseUrl: string;
  /** §5.6 — host-supplied per-object cap from the app's own registration. Oversize fails at enqueue. */
  maxUploadBytes: number;
  /** §5.5 — attempt cap (default 8) → blocked(retry-exhausted), not permanent. */
  maxAttempts?: number;
  /** §5.5 — exponential full-jitter backoff, capped (defaults 30 s → 15 min; reset on success only). */
  backoff?: { baseMs?: number; maxMs?: number };
  /** §5.5 — concurrency is 1 per origin (rate limits make parallelism counter-productive). Must be 1 in v1. */
  concurrency?: number;
  /** §5.2 — onCommitted delivery timeout (default 30 s). Rejection/timeout → failed{retryable: commit-failed}. */
  commitTimeoutMs?: number;
  /** §8 — done-item blob settle window (default 0: the 201 is authoritative). */
  doneSettleMs?: number;
  /** E1 addition (spec-silent): per-attempt fetch timeout (authorize + PUT, default 300 s = URL TTL cap). */
  uploadTimeoutMs?: number;
  /**
   * E2 (§5.4/§5.5) — trigger tuning. The fallbacks themselves are mandatory
   * (§5.4); these keys only tune/limit when they fire, and every default is
   * the spec behaviour.
   */
  triggers?: {
    /** §5.4 — drain once when the queue opens (creation). Default true. */
    syncOnOpen?: boolean;
    /** §5.4 — drain on reachability hints (online event + healthz probe). Default true. */
    syncOnReconnect?: boolean;
    /**
     * §5.5 — per-origin visibility-change cooldown in ms (no thundering herd
     * on visibility change). 0 disables the visibility trigger. Default 5000.
     */
    visibilityCooldownMs?: number;
  };
  /** E1 addition (test seam): full-jitter source, default Math.random. */
  random?: () => number;
}

export interface ResolvedConfig {
  baseUrl: URL;
  maxUploadBytes: number;
  maxAttempts: number;
  backoffBaseMs: number;
  backoffMaxMs: number;
  concurrency: number;
  commitTimeoutMs: number;
  doneSettleMs: number;
  uploadTimeoutMs: number;
  triggers: {
    syncOnOpen: boolean;
    syncOnReconnect: boolean;
    visibilityCooldownMs: number;
  };
  random: () => number;
}

const DEFAULT_MAX_ATTEMPTS = 8; // §5.5
const DEFAULT_BACKOFF_BASE_MS = 30_000; // §5.5 — 30 s
const DEFAULT_BACKOFF_MAX_MS = 15 * 60_000; // §5.5 — 15 min
const DEFAULT_COMMIT_TIMEOUT_MS = 30_000; // §5.2 — host metadata hand-off
const DEFAULT_UPLOAD_TIMEOUT_MS = 300_000; // = DOKUMENQ_SIGNED_URL_TTL_MAX (API.md §1.1)
const DEFAULT_VISIBILITY_COOLDOWN_MS = 5_000; // §5.5 — per-origin visibility cooldown

const KNOWN_KEYS: ReadonlySet<string> = new Set([
  "baseUrl",
  "maxUploadBytes",
  "maxAttempts",
  "backoff",
  "concurrency",
  "commitTimeoutMs",
  "doneSettleMs",
  "uploadTimeoutMs",
  "triggers",
  "random",
]);

/**
 * §2 — credential-shaped key names a host might use to hand the engine a
 * secret. The list is deliberately broad; the engine holds no credentials by
 * design, so anything on it in a config is a loud construction error.
 */
const CREDENTIAL_KEY_PATTERN =
  /token|secret|password|passwd|credential|api[-_]?key|authorization|bearer|session|cookie|mac/i;

export class ConfigError extends TypeError {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

function assertPlainObject(value: unknown): asserts value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ConfigError("config must be a plain object");
  }
}

/** Rejects credential-shaped config keys outright (§2 invariant, test-pinned). */
function rejectCredentialKeys(keys: string[]): void {
  const offenders = keys.filter((k) => CREDENTIAL_KEY_PATTERN.test(k));
  if (offenders.length > 0) {
    throw new ConfigError(
      `config contains credential-shaped key(s) [${offenders.join(", ")}]: the engine never holds tokens, ` +
        `credentials, or pre-signed URLs (docs/OFFLINE-SYNC.md §2). Authorization belongs to the injected ` +
        `Authorizer, implemented host-side.`,
    );
  }
}

function rejectCredentialValues(config: Record<string, unknown>): void {
  for (const [key, value] of Object.entries(config)) {
    if (
      typeof value === "string" &&
      /bearer\s+[A-Za-z0-9+/_-]{8,}|hmac|sha256=[A-Za-z0-9]+|mac=[A-Za-z0-9_-]+/i.test(value)
    ) {
      throw new ConfigError(
        `config.${key} carries credential-looking content: the engine never holds tokens, credentials, ` +
          `or pre-signed URLs (docs/OFFLINE-SYNC.md §2).`,
      );
    }
  }
}

function requireNumber(config: Record<string, unknown>, key: string): number {
  const value = config[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ConfigError(`config.${key} must be a finite number`);
  }
  return value;
}

export function resolveConfig(raw: unknown): ResolvedConfig {
  assertPlainObject(raw);
  const keys = Object.keys(raw);

  // §2 — fail loudly before anything else.
  rejectCredentialKeys(keys.filter((k) => !KNOWN_KEYS.has(k)));
  rejectCredentialValues(raw);

  const unknownKeys = keys.filter((k) => !KNOWN_KEYS.has(k));
  if (unknownKeys.length > 0) {
    throw new ConfigError(
      `unknown config key(s) [${unknownKeys.join(", ")}]: the config shape is closed ` +
        "(docs/OFFLINE-SYNC.md §3). If the engine ignored extra keys, a host could smuggle credentials past the §2 boundary.",
    );
  }

  // baseUrl: http(s), no credentials/userinfo — it anchors the same-origin
  // check on every signed URL (§2.1).
  const baseUrlRaw = raw["baseUrl"];
  if (typeof baseUrlRaw !== "string" || baseUrlRaw.length === 0) {
    throw new ConfigError("config.baseUrl must be a non-empty string");
  }
  let baseUrl: URL;
  try {
    baseUrl = new URL(baseUrlRaw);
  } catch {
    throw new ConfigError(`config.baseUrl is not a valid URL: ${baseUrlRaw.length} chars given`);
  }
  if (baseUrl.protocol !== "https:" && baseUrl.protocol !== "http:") {
    throw new ConfigError("config.baseUrl must be http(s)");
  }
  if (baseUrl.username !== "" || baseUrl.password !== "") {
    throw new ConfigError("config.baseUrl must not carry credentials (userinfo)");
  }

  const maxUploadBytes = requireNumber(raw, "maxUploadBytes");
  if (!(maxUploadBytes > 0)) {
    throw new ConfigError("config.maxUploadBytes must be > 0 (§5.6: the cap is host config)");
  }

  const maxAttempts =
    raw["maxAttempts"] === undefined ? DEFAULT_MAX_ATTEMPTS : requireNumber(raw, "maxAttempts");
  if (!(maxAttempts >= 1)) {
    throw new ConfigError("config.maxAttempts must be >= 1");
  }

  const concurrency = raw["concurrency"] === undefined ? 1 : requireNumber(raw, "concurrency");
  if (concurrency !== 1) {
    throw new ConfigError(
      "config.concurrency must be 1 in v1 (§5.5: one item in flight — /v1/authorize is 60/min per app, " +
        "the signed PUT 20/min per subject; multi-tab concurrency is E2 scope)",
    );
  }

  const backoffRaw = raw["backoff"];
  let backoffBaseMs = DEFAULT_BACKOFF_BASE_MS;
  let backoffMaxMs = DEFAULT_BACKOFF_MAX_MS;
  if (backoffRaw !== undefined) {
    assertPlainObject(backoffRaw);
    const backoffKeys = Object.keys(backoffRaw);
    const badBackoffKeys = backoffKeys.filter((k) => k !== "baseMs" && k !== "maxMs");
    if (badBackoffKeys.length > 0) {
      throw new ConfigError(`unknown config.backoff key(s) [${badBackoffKeys.join(", ")}]`);
    }
    if (backoffRaw["baseMs"] !== undefined) {
      const v = backoffRaw["baseMs"];
      if (typeof v !== "number" || !(v > 0)) {
        throw new ConfigError("config.backoff.baseMs must be > 0");
      }
      backoffBaseMs = v;
    }
    if (backoffRaw["maxMs"] !== undefined) {
      const v = backoffRaw["maxMs"];
      if (typeof v !== "number" || !(v > 0)) {
        throw new ConfigError("config.backoff.maxMs must be > 0");
      }
      backoffMaxMs = v;
    }
    if (backoffMaxMs < backoffBaseMs) {
      throw new ConfigError("config.backoff.maxMs must be >= baseMs (§5.5: capped curve)");
    }
  }

  const commitTimeoutMs =
    raw["commitTimeoutMs"] === undefined
      ? DEFAULT_COMMIT_TIMEOUT_MS
      : requireNumber(raw, "commitTimeoutMs");
  if (!(commitTimeoutMs > 0)) throw new ConfigError("config.commitTimeoutMs must be > 0");

  const doneSettleMs = raw["doneSettleMs"] === undefined ? 0 : requireNumber(raw, "doneSettleMs");
  if (!(doneSettleMs >= 0))
    throw new ConfigError("config.doneSettleMs must be >= 0 (§8: default 0)");

  const uploadTimeoutMs =
    raw["uploadTimeoutMs"] === undefined
      ? DEFAULT_UPLOAD_TIMEOUT_MS
      : requireNumber(raw, "uploadTimeoutMs");
  if (!(uploadTimeoutMs > 0)) throw new ConfigError("config.uploadTimeoutMs must be > 0");

  // E2 (§5.4/§5.5) — trigger tuning; closed key set like every config surface.
  const triggersRaw = raw["triggers"];
  let syncOnOpen = true;
  let syncOnReconnect = true;
  let visibilityCooldownMs = DEFAULT_VISIBILITY_COOLDOWN_MS;
  if (triggersRaw !== undefined) {
    assertPlainObject(triggersRaw);
    const triggerKeys = Object.keys(triggersRaw);
    const badTriggerKeys = triggerKeys.filter(
      (k) => k !== "syncOnOpen" && k !== "syncOnReconnect" && k !== "visibilityCooldownMs",
    );
    if (badTriggerKeys.length > 0) {
      throw new ConfigError(`unknown config.triggers key(s) [${badTriggerKeys.join(", ")}]`);
    }
    if (triggersRaw["syncOnOpen"] !== undefined) {
      const v = triggersRaw["syncOnOpen"];
      if (typeof v !== "boolean")
        throw new ConfigError("config.triggers.syncOnOpen must be a boolean");
      syncOnOpen = v;
    }
    if (triggersRaw["syncOnReconnect"] !== undefined) {
      const v = triggersRaw["syncOnReconnect"];
      if (typeof v !== "boolean")
        throw new ConfigError("config.triggers.syncOnReconnect must be a boolean");
      syncOnReconnect = v;
    }
    if (triggersRaw["visibilityCooldownMs"] !== undefined) {
      const v = triggersRaw["visibilityCooldownMs"];
      if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
        throw new ConfigError(
          "config.triggers.visibilityCooldownMs must be a finite number >= 0 (0 disables the trigger)",
        );
      }
      visibilityCooldownMs = v;
    }
  }

  const random = raw["random"] === undefined ? Math.random : (raw["random"] as () => number);
  if (typeof random !== "function") throw new ConfigError("config.random must be a function");

  return {
    baseUrl,
    maxUploadBytes,
    maxAttempts,
    backoffBaseMs,
    backoffMaxMs,
    concurrency,
    commitTimeoutMs,
    doneSettleMs,
    uploadTimeoutMs,
    triggers: { syncOnOpen, syncOnReconnect, visibilityCooldownMs },
    random,
  };
}

export const defaultClock: Clock = {
  now: () => Date.now(),
  setTimeout: (handler, timeoutMs) => setTimeout(handler, timeoutMs),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

export const defaultLogger: Logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};
