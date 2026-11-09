//! Queue schema/protocol versioning (docs/OFFLINE-SYNC.md §9).
//!
//! Rules that ship in E1 because they constrain the schema E1 writes:
//!
//! - The IndexedDB database is opened WITHOUT a version argument
//!   (`indexedDB.open(name)`), so the engine accepts whatever the browser has
//!   and never raises VersionError against a newer engine's DB.
//! - Every item carries an integer `protocolVersion`.
//! - An item whose `protocolVersion` this engine does not know is NEVER
//!   rewritten and NEVER deleted. It is surfaced as
//!   `failed{blocked: unsupported-version}` ("update the app") as an
//!   in-memory overlay only — the persisted record is untouched so a newer
//!   engine (after the app updates) can still process it. This is how
//!   "never rewrite" and "only mark it blocked" (§9) hold at once.
//! - Migrations (structured rewrites between versions) are E3; until one
//!   exists an unknown version is refused, not guessed. Because no migration
//!   has ever shipped, ANY version other than CURRENT is unknown.

import type { QueueItem } from './types.ts';

/** Current item schema version (§4/§9). Bumping is a one-way door gated on E3 migrations. */
export const PROTOCOL_VERSION = 1;

/** §4 — IndexedDB object store name. */
export const IDB_STORE_NAME = 'dokumenq-offline-v1';

/** IndexedDB database name (per origin; two hosts never share one, §7.2). */
export const IDB_DB_NAME = 'dokumenq-offline';

/** True when this engine knows how to process the item's schema version. */
export function isKnownVersion(item: Pick<QueueItem, 'protocolVersion'>): boolean {
  return item.protocolVersion === PROTOCOL_VERSION;
}

/**
 * §9 — the in-memory blocked overlay for unknown-version items: the visible
 * state the host sees, without any persisted mutation of the record.
 */
export function unsupportedVersionFailure(item: Pick<QueueItem, 'protocolVersion'>): {
  class: 'blocked';
  code: 'unsupported-version';
  message: string;
} {
  return {
    class: 'blocked',
    code: 'unsupported-version',
    message:
      `item protocolVersion ${item.protocolVersion} is newer than this engine (${PROTOCOL_VERSION}); ` +
      'update the app (docs/OFFLINE-SYNC.md §9). The record was not rewritten or deleted.',
  };
}

/**
 * True when the persisted record may be mutated by this engine. Unknown
 * versions are read-only forever (§9: never downgrade-write).
 */
export function mayWriteRecord(item: Pick<QueueItem, 'protocolVersion'>): boolean {
  return isKnownVersion(item);
}
