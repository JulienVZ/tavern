// SPDX-License-Identifier: AGPL-3.0-or-later

// What the screens say of a conversation (task 12), pure.

import type { ConversationInfo, MessageRow } from "./api";
import { compose, t, withoutDirectionControls, type Composed } from "./i18n";

/** The bytes a message may hold (the padding's content: 64 KiB less 4). */
export const MAX_TEXT_BYTES = 65_532;

/** From this size on, the count of bytes is shown. */
export const SHOW_BYTES_FROM = 60_000;

/** UTF-8 bytes of `text`, as the engine counts them. */
export function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** A name without direction controls, or `null` if nothing is left of it. */
function cleaned(name: string | null): string | null {
  const left = name === null ? "" : withoutDirectionControls(name);
  return left === "" ? null : left;
}

/** The name a conversation shows: the other user's, else a generic one. */
export function peerName(conversation: ConversationInfo): string {
  return (
    cleaned(conversation.peerDisplayName) ??
    cleaned(conversation.peerHandle) ??
    t("conversation.unknown")
  );
}

/**
 * The other user as trust speaks of them: the display name, chosen by them
 * and shared by anyone, with the handle, which is unique on the instance.
 * To insert in a message.
 */
export function peerLabel(conversation: ConversationInfo): string | Composed {
  const name = cleaned(conversation.peerDisplayName);
  const handle = cleaned(conversation.peerHandle);
  if (handle === null) {
    return name ?? t("conversation.unknown");
  }
  return name === null ? `@${handle}` : compose("conversation.peer_label", { name, handle });
}

/** The first letter of a name, for an avatar. */
export function initial(name: string): string {
  return [...withoutDirectionControls(name).trim()][0]?.toLocaleUpperCase() ?? "?";
}

/**
 * Whether the composer takes a message. A message written while the
 * conversation prepares itself waits in the outbox; only what can never
 * send from here (read only, an instance too old, a DM continued
 * elsewhere, a conversation broken) is refused.
 */
export function canSend(conversation: ConversationInfo): boolean {
  return !(
    conversation.readOnly ||
    conversation.instanceTooOld ||
    conversation.continuedBy !== null ||
    conversation.state === "broken_by_alarm" ||
    conversation.state === "broken_by_resyncs"
  );
}

/**
 * The excerpt of a row in the list, without direction controls: shown in a
 * line with other texts, as a name is. The message itself keeps them.
 */
export function excerpt(row: MessageRow, ownUserId: string | undefined): string {
  switch (row.kind) {
    case "text": {
      const own = row.localId !== null || (ownUserId !== undefined && row.senderUserId === ownUserId);
      const line = withoutDirectionControls(row.text).replace(/\s+/g, " ").trim();
      return own ? t("list.you", { text: line }) : line;
    }
    case "unreadable":
      return t("list.unreadable");
    case "gap":
      return t("list.gap");
    case "generation":
      return t("list.generation");
  }
}

/** The members' devices of the other user, in `joined` only. */
export function peerDevices(conversation: ConversationInfo): number | null {
  const devices = conversation.memberDevices;
  if (devices === null || conversation.peerId === null) {
    return null;
  }
  return devices.find((member) => member.userId === conversation.peerId)?.devices ?? 0;
}
