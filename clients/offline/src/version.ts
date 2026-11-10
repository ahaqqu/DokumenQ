//! Queue schema/protocol versioning (docs/OFFLINE-SYNC.md §9).
//!
//! - The IndexedDB database is opened WITHOUT a version argument
//!   (`indexedDB.open(name)`), so the engine accepts whatever the browser has
//!   and never raises VersionError against a newer engine's DB (shipped E1).
//! - Every item carries an integer `protocolVersion`.
//! - An item whose `protocolVersion` this engine does not know is NEVER
//!   rewritten and NEVER deleted. It is surfaced as
//!   `failed{blocked: unsupported-version}` as an in-memory overlay only —
//!   the persisted record is untouched so the engine that owns that version
//!   can still process it (shipped E1). A non-integer stamp (corrupt record,
//!   e.g. `NaN`) fails every classifier and is refused the same way (E3
//!   hardening).
//! - **Migrations** (structured rewrites between `protocolVersion`s; E3):
//!   a record OLDER than this engine migrates stepwise through
//!   [`MIGRATIONS`] at load time — idempotent (each step runs only on
//!   records stamped at exactly its `from` version) and resumable (one
//!   record = one storage put = one atomic rewrite; a crash between records
//!   resumes at the next load, and already-migrated records skip by their
//!   stamp). A record BELOW the current version with no registered step is
//!   refused, not guessed: same overlay as above, never rewritten, never
//!   deleted. The registry is EMPTY today as a matter of fact, not omission:
//!   no schema change has ever shipped (E1 #28, E2 #30, E3 all write
//!   `protocolVersion` 1), so records move across those milestones without
//!   any rewrite.

import type { QueueItem } from "./types.ts";

/** Current item schema version (§4/§9). Bumping is a one-way door: the bump registers its migration step(s) in `MIGRATIONS`, same PR. */
export const PROTOCOL_VERSION = 1;

/** §4 — IndexedDB object store name. */
export const IDB_STORE_NAME = "dokumenq-offline-v1";

/** IndexedDB database name (per origin; two hosts never share one, §7.2). */
export const IDB_DB_NAME = "dokumenq-offline";

/**
 * §9 (E3) — one migration step: rewrite a record from `protocolVersion V` to
 * `V + 1`. A step must be:
 * - **pure** — a function of the record only (no clock, no I/O), so a re-run
 *   after a crash converges on the same result;
 * - **complete** — it returns a full `QueueItem` (no sparse patch); the
 *   result is persisted verbatim;
 * - **total** — it never throws on a well-formed record of its `from`
 *   version. A record it cannot interpret must be thrown on: the open then
 *   fails loudly and the record stays at `V` in storage — never rewritten,
 *   guessed, or deleted (§9). There is no per-record refuse channel inside
 *   migration: the only legal non-throwing outcome is a record stamped
 *   exactly `from + 1` (a step that returns its input unchanged trips that
 *   stamp check and throws as a registry bug — see [`migrateRecord`]).
 * A step runs ONLY on records stamped at exactly its `from` version — that
 * stamp gate is what makes the chain idempotent.
 */
export type MigrationStep = (item: QueueItem) => QueueItem;

/**
 * §9 (E3) — the migration registry, keyed by the `from` version; the step at
 * key `V` rewrites `V` → `V + 1`. The first version bump registers its
 * step(s) HERE in the same PR as the bump: a version that ships without its
 * step refuses the records it cannot rewrite (blocked overlay), never a
 * guessed rewrite.
 */
export const MIGRATIONS: Readonly<Record<number, MigrationStep>> = {};

/**
 * §9 (E3) — migrate a record to `target` (default: the engine's current
 * version), stepwise `V → V + 1 → …`. Returns the MIGRATED record (a new
 * object; the input is never mutated), the input itself when it is already
 * at/above `target` (the caller refuses above-target records as
 * unknown-newer, §9), or **null** when a step is missing (a gap below
 * target — refuse, never guess). A `NaN` stamp also falls straight through
 * (`NaN < target` is false), so callers must refuse non-integer stamps
 * before migrating — the engine does this in `absorb`. A registry bug (a
 * step that does not stamp exactly `from + 1`) throws: it is an engine
 * defect to fix in CI, not a record property to tolerate.
 */
export function migrateRecord(
  item: QueueItem,
  migrations: Readonly<Record<number, MigrationStep>> = MIGRATIONS,
  target: number = PROTOCOL_VERSION,
): QueueItem | null {
  let current = item;
  while (current.protocolVersion < target) {
    const step = migrations[current.protocolVersion];
    if (step === undefined) return null;
    const next = step(current);
    if (next.protocolVersion !== current.protocolVersion + 1) {
      throw new Error(
        `migration step for protocolVersion ${current.protocolVersion} produced ${next.protocolVersion}; ` +
          `expected exactly ${current.protocolVersion + 1} (§9)`,
      );
    }
    current = next;
  }
  return current;
}

/** True when this engine knows how to process the item's schema version. */
export function isKnownVersion(item: Pick<QueueItem, "protocolVersion">): boolean {
  return item.protocolVersion === PROTOCOL_VERSION;
}

/**
 * §9 — the in-memory blocked overlay for unknown-version items: the visible
 * state the host sees, without any persisted mutation of the record. The
 * message distinguishes the three refusal reasons: a record NEWER than this
 * engine ("update the app"), a record OLDER than this engine whose migration
 * step is not registered (a gap — the record is stuck by design until an
 * engine carrying the step runs), and a non-integer `protocolVersion` (a
 * corrupt stamp no classifier accepts).
 */
export function unsupportedVersionFailure(item: Pick<QueueItem, "protocolVersion">): {
  class: "blocked";
  code: "unsupported-version";
  message: string;
} {
  if (item.protocolVersion > PROTOCOL_VERSION) {
    return {
      class: "blocked",
      code: "unsupported-version",
      message:
        `item protocolVersion ${item.protocolVersion} is newer than this engine (${PROTOCOL_VERSION}); ` +
        "update the app (docs/OFFLINE-SYNC.md §9). The record was not rewritten or deleted.",
    };
  }
  if (!Number.isInteger(item.protocolVersion)) {
    return {
      class: "blocked",
      code: "unsupported-version",
      message:
        `item protocolVersion ${item.protocolVersion} is not an integer schema version this engine can ` +
        "interpret; the record was not rewritten or deleted (docs/OFFLINE-SYNC.md §9).",
    };
  }
  return {
    class: "blocked",
    code: "unsupported-version",
    message:
      `item protocolVersion ${item.protocolVersion} predates this engine (${PROTOCOL_VERSION}) and no ` +
      "migration step is registered for the gap; the record was not rewritten or deleted " +
      "(docs/OFFLINE-SYNC.md §9).",
  };
}

/**
 * True when the persisted record may be mutated by this engine. Unknown
 * versions are read-only forever (§9: never downgrade-write); migrated
 * records carry the current stamp and are writable again.
 */
export function mayWriteRecord(item: Pick<QueueItem, "protocolVersion">): boolean {
  return isKnownVersion(item);
}
