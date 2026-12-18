// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it } from "vitest";

import { BOB, ME, info, text } from "../test/conversations";
import { canSend, excerpt, peerDevices, peerName, utf8Bytes } from "./conversation";
import { setLocale } from "./i18n";

beforeEach(() => {
  setLocale("en");
});

describe("a conversation", () => {
  it("counts the bytes of a text as the engine does", () => {
    expect(utf8Bytes("abc")).toBe(3);
    expect(utf8Bytes("é")).toBe(2);
    expect(utf8Bytes("🙂")).toBe(4);
  });

  it("takes a message unless nothing can ever be sent from here", () => {
    expect(canSend(info())).toBe(true);
    // Preparing: the message waits in the outbox.
    expect(canSend(info({ state: "awaiting_welcome" }))).toBe(true);
    expect(canSend(info({ readOnly: true }))).toBe(false);
    expect(canSend(info({ instanceTooOld: true }))).toBe(false);
    expect(canSend(info({ continuedBy: "x" }))).toBe(false);
    expect(canSend(info({ state: "broken_by_alarm" }))).toBe(false);
    expect(canSend(info({ state: "broken_by_resyncs" }))).toBe(false);
  });

  it("is named after the other user", () => {
    expect(peerName(info())).toBe("Bob");
    expect(peerName(info({ peerDisplayName: null }))).toBe("bob");
    expect(peerName(info({ peerDisplayName: null, peerHandle: null }))).toBe("Conversation");
  });

  it("shows its last row as an excerpt", () => {
    expect(excerpt(text(1, "hello\n  there", 0), ME)).toBe("hello there");
    expect(excerpt(text(1, "mine", 0, ME), ME)).toBe("You: \u2068mine\u2069");
    expect(excerpt({ ...text(1, "", 0), kind: "unreadable" }, ME)).toBe("Unreadable message");
    expect(excerpt({ ...text(1, "", 0), kind: "gap", until: 4 }, ME)).toBe("Messages missed");
  });

  it("counts the other user's devices in the group held", () => {
    expect(peerDevices(info())).toBe(2);
    expect(peerDevices(info({ memberDevices: [{ userId: ME, devices: 1 }] }))).toBe(0);
    expect(peerDevices(info({ memberDevices: null }))).toBeNull();
    expect(BOB).not.toBe(ME);
  });
});
