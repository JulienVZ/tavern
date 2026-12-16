// SPDX-License-Identifier: AGPL-3.0-or-later

// The conversations of the signed-in account (task 12): the list in the
// panel, and what tells an open conversation to read itself again. The
// list is read without the network; it is read again on every event of a
// conversation, on each connection and on `reload`, one reading at a time
// (one more after it when something changed meanwhile).

import { api, type CommandError, type ConversationSummary } from "./api";
import { openConversation } from "./nav.svelte";
import { guarded } from "./session.svelte";

export const conversations = $state({
  list: [] as ConversationSummary[],
  loading: true,
  error: null as CommandError | null,
  /** Counts the events of each conversation: its view reads itself again. */
  changes: {} as Record<string, number>,
});

let reading: Promise<void> | null = null;
let again = false;

/** Reads the list again; a call during a reading makes one more after it. */
export function refreshConversations(): Promise<void> {
  if (reading !== null) {
    again = true;
    return reading;
  }
  reading = (async () => {
    do {
      again = false;
      const result = await guarded(() => api.conversations());
      conversations.loading = false;
      if (result.ok) {
        conversations.list = sorted(result.value);
        conversations.error = null;
      } else {
        conversations.error = result.error;
      }
    } while (again);
    reading = null;
  })();
  return reading;
}

/** The latest activity first; a conversation without rows last, by id. */
function sorted(list: ConversationSummary[]): ConversationSummary[] {
  return [...list].sort(
    (a, b) =>
      (b.last?.sentAtMs ?? -1) - (a.last?.sentAtMs ?? -1) ||
      a.conversation.conversationId.localeCompare(b.conversation.conversationId),
  );
}

/** A conversation changed: its view and the list read it again. */
export function conversationChanged(id: string): void {
  conversations.changes[id] = (conversations.changes[id] ?? 0) + 1;
  void refreshConversations();
}

/** Every unread message of the list. */
export function totalUnread(): number {
  return conversations.list.reduce((sum, item) => sum + item.unread, 0);
}

/**
 * Opens the DM with a friend: the one listed (the end of its chain of
 * continuations), or a new one; returns the error, if any.
 */
export async function openDm(userId: string): Promise<CommandError | null> {
  const listed = conversations.list.find((item) => item.conversation.peerId === userId);
  if (listed !== undefined) {
    openConversation(listed.conversation.conversationId);
    return null;
  }
  const result = await guarded(() => api.createDm(userId));
  if (!result.ok) {
    return result.error;
  }
  await refreshConversations();
  openConversation(result.value);
  return null;
}

/** Forgets the list (sign-out, tests). */
export function forgetConversations(): void {
  conversations.list = [];
  conversations.loading = true;
  conversations.error = null;
  conversations.changes = {};
}
