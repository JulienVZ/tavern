// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import type { ConversationInfo } from "./api";
import { banner, type Banner } from "./banner";
import { canSend } from "./conversation";
import { BOB, ME, info } from "../test/conversations";

const NEXT = "00000000-0000-7000-8000-00000000c009";

/** The row, level, action, pill and sending of `conversation`'s banner. */
function of(overrides: Partial<ConversationInfo>): Omit<Banner, never> | null {
  return banner(info(overrides));
}

// One line per row of the table (plan §3.1), in its order.
describe("each row of the table", () => {
  const cases: [string, Partial<ConversationInfo>, Banner][] = [
    [
      "1 an alarm, a key changed",
      { state: "broken_by_alarm", openAlarms: ["identity_changed"] },
      { row: "alarm_identity", level: "alarm", action: "view_trust", pill: "alarm", sending: "blocked" },
    ],
    [
      "1 an alarm, a device's key changed",
      { state: "broken_by_alarm", openAlarms: ["device_changed"] },
      { row: "alarm_device", level: "alarm", action: "view_trust", pill: "alarm", sending: "blocked" },
    ],
    [
      "1 an alarm of another kind",
      { state: "broken_by_alarm", openAlarms: ["leaf"] },
      { row: "alarm_other", level: "alarm", action: "view_trust", pill: "alarm", sending: "blocked" },
    ],
    [
      "2 broken by its resyncs",
      { state: "broken_by_resyncs" },
      { row: "broken", level: "alarm", action: "retry_resync", pill: "broken", sending: "blocked" },
    ],
    [
      "3 broken, the retry failed",
      { state: "broken_by_resyncs", resyncRetry: "failed" },
      { row: "broken_retry_failed", level: "alarm", action: "recreate", pill: "broken", sending: "blocked" },
    ],
    [
      "4 instance too old",
      { instanceTooOld: true },
      { row: "instance_too_old", level: "warn", action: null, pill: "instance_too_old", sending: "read_only" },
    ],
    [
      "5 continued",
      { continuedBy: NEXT },
      { row: "continued", level: "neutral", action: "open_continuation", pill: null, sending: "read_only" },
    ],
    [
      "6 read only",
      { readOnly: true },
      { row: "read_only", level: "neutral", action: null, pill: "read_only", sending: "blocked" },
    ],
    [
      "7 client to update",
      { clientOutdatedSinceMs: 1 },
      { row: "client_outdated", level: "warn", action: null, pill: "client_outdated", sending: "allowed" },
    ],
    [
      "8 key unavailable",
      { state: "no_group", keysUnavailable: true },
      { row: "keys_unavailable", level: "warn", action: null, pill: "keys_unavailable", sending: "waiting" },
    ],
    // As the engine gives it (`a_recreation_given_up_goes_again_once_the_
    // pinned_key_is_served`): keeping the key lifted the alarm.
    [
      "9 waiting for the instance, a key",
      { state: "needs_recreation", recreatePinned: true, creationFailed: true, openAlarms: [], recreateCause: "identity_changed" },
      {
        row: "waiting_instance_identity",
        level: "warn",
        action: null,
        pill: "waiting_instance",
        sending: "waiting",
      },
    ],
    [
      "9 waiting for the instance, a device's key",
      { state: "needs_recreation", recreatePinned: true, creationFailed: true, openAlarms: [], recreateCause: "device_changed" },
      {
        row: "waiting_instance_device",
        level: "warn",
        action: null,
        pill: "waiting_instance",
        sending: "waiting",
      },
    ],
    [
      "9 waiting for the instance, a decision of an earlier version",
      { state: "needs_recreation", recreatePinned: true, creationFailed: true, openAlarms: [], recreateCause: null },
      {
        row: "waiting_instance",
        level: "warn",
        action: null,
        pill: "waiting_instance",
        sending: "waiting",
      },
    ],
    [
      "9b recreating with the pinned keys",
      { state: "needs_recreation", recreatePinned: true },
      { row: "recreating_pinned", level: "info", action: null, pill: "preparing", sending: "waiting" },
    ],
    [
      "10 could not create",
      { state: "no_group", creationFailed: true },
      {
        row: "creation_failed",
        level: "info",
        action: "retry_creation",
        pill: "creation_failed",
        sending: "waiting",
      },
    ],
    [
      "11 being removed",
      { state: "being_removed" },
      { row: "being_removed", level: "info", action: null, pill: "preparing", sending: "waiting" },
    ],
    [
      "12 cannot join",
      { state: "unjoinable" },
      { row: "unjoinable", level: "info", action: null, pill: "unjoinable", sending: "waiting" },
    ],
    [
      "13 outside",
      { state: "outside" },
      { row: "outside", level: "info", action: null, pill: "preparing", sending: "waiting" },
    ],
    [
      "14 to recreate",
      { state: "needs_recreation" },
      { row: "needs_recreation", level: "info", action: null, pill: "preparing", sending: "waiting" },
    ],
    [
      "16 a participant without a device",
      { memberDevices: [{ userId: ME, devices: 1 }] },
      { row: "no_device", level: "info", action: null, pill: null, sending: "allowed" },
    ],
  ];

  for (const [name, overrides, expected] of cases) {
    it(name, () => {
      expect(of(overrides)).toEqual(expected);
    });
  }

  it("15 preparing, in every state before the group is held", () => {
    for (const state of ["no_group", "creating", "awaiting_welcome", "joining", "resyncing"] as const) {
      expect(of({ state, memberDevices: null })?.row, state).toBe("preparing");
    }
  });

  it("nothing in a joined conversation with nothing to say", () => {
    expect(of({})).toBeNull();
  });

  it("nothing while the devices of the group are unknown", () => {
    expect(of({ memberDevices: null })).toBeNull();
  });

  it("16 counts the other user's devices, never this account's", () => {
    expect(of({ memberDevices: [{ userId: BOB, devices: 1 }] })).toBeNull();
  });
});

// Each pair of conditions that overlap: the first row wins.
describe("the order of the rows", () => {
  const order: [string, Partial<ConversationInfo>, string][] = [
    ["an alarm before a read-only DM", { state: "broken_by_alarm", readOnly: true }, "alarm_other"],
    ["an alarm before an instance too old", { state: "broken_by_alarm", instanceTooOld: true }, "alarm_other"],
    ["a key changed before a device's", { state: "broken_by_alarm", openAlarms: ["device_changed", "identity_changed"] }, "alarm_identity"],
    ["broken before an instance too old", { state: "broken_by_resyncs", instanceTooOld: true }, "broken"],
    ["broken before continued", { state: "broken_by_resyncs", continuedBy: NEXT }, "broken"],
    ["an instance too old before continued", { instanceTooOld: true, continuedBy: NEXT }, "instance_too_old"],
    ["an instance too old before read only", { instanceTooOld: true, readOnly: true }, "instance_too_old"],
    ["continued before read only", { continuedBy: NEXT, readOnly: true }, "continued"],
    ["read only before a client to update", { readOnly: true, clientOutdatedSinceMs: 1 }, "read_only"],
    ["read only before a key unavailable (I1)", { readOnly: true, keysUnavailable: true }, "read_only"],
    ["a client to update before a key unavailable", { clientOutdatedSinceMs: 1, keysUnavailable: true }, "client_outdated"],
    ["a key unavailable before the recreation", { keysUnavailable: true, recreatePinned: true }, "keys_unavailable"],
    ["waiting for the instance before could not create", { state: "no_group", recreatePinned: true, creationFailed: true }, "waiting_instance"],
    ["the pinned recreation before its state", { state: "unjoinable", recreatePinned: true }, "recreating_pinned"],
    ["could not create before to recreate", { state: "needs_recreation", creationFailed: true }, "creation_failed"],
    ["a failed creation shows only where there is no group", { state: "joining", creationFailed: true, memberDevices: null }, "preparing"],
  ];

  for (const [name, overrides, row] of order) {
    it(name, () => {
      expect(of(overrides)?.row).toBe(row);
    });
  }

  it("never offers the retry of a read-only DM, nor while it is tried", () => {
    expect(of({ state: "broken_by_resyncs", readOnly: true })?.action).toBeNull();
    expect(of({ state: "broken_by_resyncs", resyncRetry: "trying" })?.action).toBeNull();
  });

  it("never offers to recreate a read-only DM: the instance would refuse it", () => {
    const broken = of({ state: "broken_by_resyncs", resyncRetry: "failed", readOnly: true });
    expect(broken).toEqual({
      row: "broken_retry_failed_read_only",
      level: "alarm",
      action: null,
      pill: "broken",
      sending: "blocked",
    });
  });

  it("waits for its group under a client to update until joined", () => {
    expect(of({ state: "outside", clientOutdatedSinceMs: 1 })?.sending).toBe("waiting");
  });
});

describe("the composer", () => {
  it("is open exactly where the banner allows or waits", () => {
    const overrides: Partial<ConversationInfo>[] = [
      {},
      { state: "broken_by_alarm" },
      { state: "broken_by_resyncs" },
      { instanceTooOld: true },
      { continuedBy: NEXT },
      { readOnly: true },
      { clientOutdatedSinceMs: 1 },
      { keysUnavailable: true },
      { state: "needs_recreation", recreatePinned: true },
      { state: "no_group", creationFailed: true },
      { state: "being_removed" },
      { state: "unjoinable" },
      { state: "outside" },
      { state: "creating" },
    ];
    for (const one of overrides) {
      const shown = of(one);
      const open = shown === null || shown.sending === "allowed" || shown.sending === "waiting";
      expect(canSend(info(one)), JSON.stringify(one)).toBe(open);
    }
  });
});
