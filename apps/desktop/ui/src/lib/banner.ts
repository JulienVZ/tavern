// SPDX-License-Identifier: AGPL-3.0-or-later

// The banner of a conversation (task 12, plan §3.1): one at a time, the
// first row of the table that holds, in the order of the report (I1). Pure:
// a test per row and per pair of conditions that overlap.

import type { ConversationInfo } from "./api";
import { peerDevices } from "./conversation";

export type Level = "alarm" | "warn" | "info" | "neutral";

/** What the banner offers. */
export type Action =
  | "view_trust"
  | "retry_resync"
  | "recreate"
  | "open_continuation"
  | "retry_creation";

/** The row of the table that holds. */
export type Row =
  | "alarm_identity"
  | "alarm_device"
  | "alarm_other"
  | "broken"
  | "broken_retry_failed"
  | "broken_retry_failed_read_only"
  | "instance_too_old"
  | "continued"
  | "read_only"
  | "client_outdated"
  | "keys_unavailable"
  | "waiting_instance_identity"
  | "waiting_instance_device"
  | "waiting_instance"
  | "recreating_pinned"
  | "creation_failed"
  | "being_removed"
  | "unjoinable"
  | "outside"
  | "needs_recreation"
  | "preparing"
  | "no_device";

/** What the composer does under the banner. */
export type Sending = "blocked" | "read_only" | "waiting" | "allowed";

export interface Banner {
  row: Row;
  level: Level;
  action: Action | null;
  /** The pill of the list; `null`: the excerpt shows. */
  pill: Pill | null;
  sending: Sending;
}

export type Pill =
  | "alarm"
  | "broken"
  | "instance_too_old"
  | "read_only"
  | "client_outdated"
  | "keys_unavailable"
  | "waiting_instance"
  | "preparing"
  | "creation_failed"
  | "unjoinable";

function make(
  row: Row,
  level: Level,
  pill: Pill | null,
  sending: Sending,
  action: Action | null = null,
): Banner {
  return { row, level, action, pill, sending };
}

/** The kind of alarm the banner names: a key changed first. */
function alarmRow(conversation: ConversationInfo): Row {
  if (conversation.openAlarms.includes("identity_changed")) {
    return "alarm_identity";
  }
  if (conversation.openAlarms.includes("device_changed")) {
    return "alarm_device";
  }
  return "alarm_other";
}

/** Which key was kept: its alarm is lifted, the decision alone tells. */
function waitingRow(conversation: ConversationInfo): Row {
  switch (conversation.recreateCause) {
    case "identity_changed":
      return "waiting_instance_identity";
    case "device_changed":
      return "waiting_instance_device";
    default:
      // Kept by a version that did not note which.
      return "waiting_instance";
  }
}

/** The banner of `conversation`, or `null` in a joined conversation with nothing to say. */
export function banner(conversation: ConversationInfo): Banner | null {
  const c = conversation;
  if (c.state === "broken_by_alarm") {
    return make(alarmRow(c), "alarm", "alarm", "blocked", "view_trust");
  }
  if (c.state === "broken_by_resyncs") {
    // The instance refuses a recreation, the engine a retry, in a read-only DM.
    if (c.resyncRetry === "failed") {
      return c.readOnly
        ? make("broken_retry_failed_read_only", "alarm", "broken", "blocked")
        : make("broken_retry_failed", "alarm", "broken", "blocked", "recreate");
    }
    return make(
      "broken",
      "alarm",
      "broken",
      "blocked",
      c.readOnly || c.resyncRetry === "trying" ? null : "retry_resync",
    );
  }
  if (c.instanceTooOld) {
    return make("instance_too_old", "warn", "instance_too_old", "read_only");
  }
  if (c.continuedBy !== null) {
    return make("continued", "neutral", null, "read_only", "open_continuation");
  }
  if (c.readOnly) {
    return make("read_only", "neutral", "read_only", "blocked");
  }
  if (c.clientOutdatedSinceMs !== null) {
    return make(
      "client_outdated",
      "warn",
      "client_outdated",
      c.state === "joined" ? "allowed" : "waiting",
    );
  }
  if (c.keysUnavailable) {
    return make("keys_unavailable", "warn", "keys_unavailable", "waiting");
  }
  if (c.recreatePinned && c.creationFailed) {
    return make(waitingRow(c), "warn", "waiting_instance", "waiting");
  }
  if (c.recreatePinned) {
    return make("recreating_pinned", "info", "preparing", "waiting");
  }
  if (c.creationFailed && (c.state === "no_group" || c.state === "needs_recreation")) {
    return make("creation_failed", "info", "creation_failed", "waiting", "retry_creation");
  }
  switch (c.state) {
    case "being_removed":
      return make("being_removed", "info", "preparing", "waiting");
    case "unjoinable":
      return make("unjoinable", "info", "unjoinable", "waiting");
    case "outside":
      return make("outside", "info", "preparing", "waiting");
    case "needs_recreation":
      return make("needs_recreation", "info", "preparing", "waiting");
    case "no_group":
    case "creating":
    case "awaiting_welcome":
    case "joining":
    case "resyncing":
      return make("preparing", "info", "preparing", "waiting");
    case "joined":
      return peerDevices(c) === 0 ? make("no_device", "info", null, "allowed") : null;
  }
}
