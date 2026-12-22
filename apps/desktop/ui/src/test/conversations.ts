// SPDX-License-Identifier: AGPL-3.0-or-later

// Builders of conversations and rows for the tests.

import type { ConversationInfo, MessageRow } from "../lib/api";

export const ME = "00000000-0000-7000-8000-0000000000aa";
export const BOB = "00000000-0000-7000-8000-0000000000b0";
export const DM = "00000000-0000-7000-8000-00000000c001";

export function info(overrides: Partial<ConversationInfo> = {}): ConversationInfo {
  return {
    conversationId: DM,
    state: "joined",
    readOnly: false,
    instanceTooOld: false,
    creationFailed: false,
    stalled: false,
    keysUnavailable: false,
    outgoing: [],
    continuationOf: null,
    continuedBy: null,
    clientOutdatedSinceMs: null,
    messagesLostFromMs: null,
    resyncRetry: "none",
    recreatePinned: false,
    recreateCause: null,
    openAlarms: [],
    unread: 0,
    peerId: BOB,
    peerHandle: "bob",
    peerDisplayName: "Bob",
    memberDevices: [
      { userId: ME, devices: 1 },
      { userId: BOB, devices: 2 },
    ],
    historyFromSeq: 0,
    ...overrides,
  };
}

export function text(seq: number, body: string, at: number, from = BOB): MessageRow {
  return {
    seq,
    senderDeviceId: null,
    senderUserId: from,
    sentAtMs: at,
    localId: null,
    kind: "text",
    text: body,
  };
}
