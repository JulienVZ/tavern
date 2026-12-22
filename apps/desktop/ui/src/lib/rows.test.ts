// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { shellCappedReads, shellRowsAtMost } from "../test/shell";
import type { MessageRow, Outgoing } from "./api";
import {
  EMPTY_WINDOW,
  PAGE,
  WINDOW_MAX,
  lastRead,
  latest,
  pending,
  reread,
  rereadFrom,
  withNewer,
  withOlder,
} from "./rows";

function row(seq: number, localId: number | null = null): MessageRow {
  return {
    seq,
    senderDeviceId: null,
    senderUserId: null,
    sentAtMs: seq,
    localId,
    kind: "text",
    text: `m${seq}`,
  };
}

function range(from: number, to: number): MessageRow[] {
  return Array.from({ length: to - from + 1 }, (_, index) => row(from + index));
}

const seqs = (rows: MessageRow[]) => rows.map((each) => each.seq);

describe("the window of rows", () => {
  // Fewer rows than asked mean the start or the end of the conversation:
  // the shell must never give fewer for a reason of its own.
  it("never asks for more rows than the shell gives", () => {
    expect(WINDOW_MAX).toBeLessThanOrEqual(shellRowsAtMost());
    expect(PAGE).toBeLessThanOrEqual(shellRowsAtMost());
    expect(shellCappedReads()).toBe(2);
  });

  it("starts from the latest rows, at the start when fewer than asked", () => {
    expect(latest(range(1, 10), PAGE)).toEqual({ rows: range(1, 10), atEnd: true, atStart: true });
    expect(latest(range(101, 200), PAGE).atStart).toBe(false);
  });

  it("keeps older rows above, dropping the newest past the maximum", () => {
    let window = latest(range(401, 500), PAGE);
    for (let first = 301; first >= 1; first -= 100) {
      window = withOlder(window, range(first, first + 99), PAGE);
    }
    expect(window.rows).toHaveLength(WINDOW_MAX);
    expect(window.atEnd).toBe(true);
    // Fewer rows than asked: the start.
    window = withOlder(latest(range(501, 600), PAGE), range(1, 500), 600);
    expect(window.rows).toHaveLength(WINDOW_MAX);
    expect(seqs(window.rows).slice(-1)).toEqual([500]);
    expect(window.atEnd).toBe(false);
    expect(window.atStart).toBe(true);
  });

  it("keeps newer rows below, dropping the oldest past the maximum", () => {
    const window = withNewer(
      { rows: range(1, 500), atEnd: false, atStart: true },
      range(501, 550),
      PAGE,
    );
    expect(seqs(window.rows).slice(0, 1)).toEqual([51]);
    expect(window.rows).toHaveLength(WINDOW_MAX);
    expect(window.atEnd).toBe(true);
    expect(window.atStart).toBe(false);
  });

  it("never holds a row twice, the later reading winning", () => {
    const changed = { ...row(5), text: "changed" };
    const window = withNewer(latest(range(1, 5), PAGE), [changed, row(6)], PAGE);
    expect(seqs(window.rows)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(window.rows[4]).toEqual(changed);
  });

  it("is read again from its first row", () => {
    expect(rereadFrom(EMPTY_WINDOW)).toBeNull();
    const window = { rows: range(40, 60), atEnd: false, atStart: false };
    expect(rereadFrom(window)).toBe(39);
    const again = reread(window, range(40, 70), WINDOW_MAX);
    expect(seqs(again.rows)).toEqual(seqs(range(40, 70)));
    expect(again.atEnd).toBe(true);
    expect(again.atStart).toBe(false);
  });

  it("shows a message of the outbox until its row is there", () => {
    const outgoing: Outgoing[] = [
      { localId: 7, text: "a", status: "sending", createdAtMs: 0, failure: null },
      { localId: 8, text: "b", status: "sending", createdAtMs: 0, failure: null },
    ];
    expect(pending(outgoing, [row(1), row(2, 7)]).map((entry) => entry.localId)).toEqual([8]);
  });

  it("is read up to its last row only when it holds the end", () => {
    expect(lastRead(latest(range(1, 3), PAGE))).toBe(3);
    expect(lastRead({ rows: range(1, 3), atEnd: false, atStart: true })).toBeNull();
    expect(lastRead(EMPTY_WINDOW)).toBeNull();
  });
});
