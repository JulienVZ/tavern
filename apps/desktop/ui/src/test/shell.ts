// SPDX-License-Identifier: AGPL-3.0-or-later

// What the shell's own source says, for the tests that keep the interface
// in step with it.

import source from "../../../src-tauri/src/lib.rs?raw";

/** The most rows the shell reads at once, however many are asked. */
export function shellRowsAtMost(): number {
  const found = /^const ROWS_AT_MOST: u32 = (\d+);$/m.exec(source)?.[1];
  if (found === undefined) {
    throw new Error("ROWS_AT_MOST is no longer declared as expected in src-tauri/src/lib.rs");
  }
  return Number(found);
}

/** How many of the shell's commands cap their rows so. */
export function shellCappedReads(): number {
  return source.split("limit.min(ROWS_AT_MOST)").length - 1;
}
