// SPDX-License-Identifier: AGPL-3.0-or-later

// The friend list of the signed-in account (task 12): read by the Friends
// screen and by the badge of its entry. Read again when the instance says
// it changed (`tavern://friends`), on each connection and on `reload`.

import { api, type CommandError, type FriendLists } from "./api";
import { guarded } from "./session.svelte";

const EMPTY: FriendLists = { friends: [], received: [], sent: [], blocked: [] };

export const friends = $state({
  lists: EMPTY,
  /** Nothing read yet since sign-in. */
  loading: true,
  /** The last reading failed: what is shown may be out of date. */
  error: null as CommandError | null,
});

/** Readings started: an older one finishing late is ignored. */
let started = 0;

/** Reads the friend list again. */
export async function refreshFriends(): Promise<void> {
  started += 1;
  const reading = started;
  const result = await guarded(() => api.friends());
  if (reading !== started) {
    return;
  }
  friends.loading = false;
  if (result.ok) {
    friends.lists = result.value;
    friends.error = null;
  } else {
    friends.error = result.error;
  }
}

/** Forgets the list (sign-out, tests). */
export function forgetFriends(): void {
  started += 1;
  friends.lists = EMPTY;
  friends.loading = true;
  friends.error = null;
}
