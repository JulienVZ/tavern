// SPDX-License-Identifier: AGPL-3.0-or-later

// The window of rows a conversation's view keeps (task 12, I3): at most
// WINDOW_MAX rows, read by PAGE, in the order of their numbers. Pure, so
// that it is tested apart from the scrolling.

import type { MessageRow, Outgoing } from "./api";

export const PAGE = 100;
/** Never above what the shell gives at once (`ROWS_AT_MOST`), checked by a test. */
export const WINDOW_MAX = 500;

export interface RowWindow {
  rows: MessageRow[];
  /** The window holds the conversation's last row: nothing newer to read. */
  atEnd: boolean;
  /** Nothing older than its first row. */
  atStart: boolean;
}

export const EMPTY_WINDOW: RowWindow = { rows: [], atEnd: true, atStart: true };

/** The rows of `a` and `b` by number, each once (the later reading wins). */
function merged(a: readonly MessageRow[], b: readonly MessageRow[]): MessageRow[] {
  const bySeq = new Map<number, MessageRow>();
  for (const row of [...a, ...b]) {
    bySeq.set(row.seq, row);
  }
  return [...bySeq.values()].sort((x, y) => x.seq - y.seq);
}

/** The latest rows, as `before: null` read them with `limit`. */
export function latest(rows: MessageRow[], limit: number): RowWindow {
  return { rows: merged([], rows), atEnd: true, atStart: rows.length < limit };
}

/** Older rows read before the first: kept above, the newest dropped past the maximum. */
export function withOlder(window: RowWindow, older: MessageRow[], limit: number): RowWindow {
  const rows = merged(older, window.rows);
  const dropped = Math.max(0, rows.length - WINDOW_MAX);
  return {
    rows: rows.slice(0, rows.length - dropped),
    atEnd: window.atEnd && dropped === 0,
    atStart: older.length < limit,
  };
}

/** Newer rows read after the last: kept below, the oldest dropped past the maximum. */
export function withNewer(window: RowWindow, newer: MessageRow[], limit: number): RowWindow {
  const rows = merged(window.rows, newer);
  const dropped = Math.max(0, rows.length - WINDOW_MAX);
  return {
    rows: rows.slice(dropped),
    atEnd: newer.length < limit,
    atStart: window.atStart && dropped === 0,
  };
}

/**
 * The window read again from its first row (`after: first − 1`, with
 * `limit`): rows changed in place and those that came since, up to the
 * maximum.
 */
export function reread(window: RowWindow, rows: MessageRow[], limit: number): RowWindow {
  return {
    rows: merged([], rows).slice(0, WINDOW_MAX),
    atEnd: rows.length < limit,
    atStart: window.atStart,
  };
}

/** Where to read the window again from: after this number, or the latest. */
export function rereadFrom(window: RowWindow): number | null {
  const first = window.rows[0];
  return first === undefined || first.seq === 0 ? null : first.seq - 1;
}

/** The messages still to show from the outbox: those not yet among the rows. */
export function pending(outgoing: readonly Outgoing[], rows: readonly MessageRow[]): Outgoing[] {
  const delivered = new Set(rows.flatMap((row) => (row.localId === null ? [] : [row.localId])));
  return outgoing.filter((entry) => !delivered.has(entry.localId));
}

/** The last row the user can have read: the last of the window when it holds the end. */
export function lastRead(window: RowWindow): number | null {
  if (!window.atEnd) {
    return null;
  }
  return window.rows[window.rows.length - 1]?.seq ?? null;
}
