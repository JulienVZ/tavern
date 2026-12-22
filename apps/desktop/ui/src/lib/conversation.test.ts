// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it } from "vitest";

import { BOB, ME, info, text } from "../test/conversations";
import { canSend, excerpt, initial, peerDevices, peerLabel, peerName, utf8Bytes } from "./conversation";
import { setLocale, t } from "./i18n";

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

  it("is named without direction controls, wherever it is shown", () => {
    const hostile = info({ peerDisplayName: "\u2069\u202EBob", peerHandle: "\u202Ebob" });
    expect(peerName(hostile)).toBe("Bob");
    expect(peerLabel(hostile)).toEqual({ composed: "\u2068Bob\u2069 (@\u2068bob\u2069)" });
    // Inserted, the name and the handle stay isolated from each other.
    expect(t("trust.title", { name: peerLabel(hostile) })).toContain(
      "\u2068\u2068Bob\u2069 (@\u2068bob\u2069)\u2069",
    );
    expect(peerLabel(info({ peerDisplayName: null, peerHandle: "\u202Ebob" }))).toBe("@bob");
    expect(peerLabel(info({ peerDisplayName: "\u202EBob", peerHandle: null }))).toBe("Bob");
    expect(peerName(info({ peerDisplayName: null, peerHandle: "\u202Ebob" }))).toBe("bob");
    // A name made of controls only is no name.
    expect(peerName(info({ peerDisplayName: "\u202E" }))).toBe("bob");
    expect(initial("\u202Ebob")).toBe("B");
  });

  it("shows its last row as an excerpt", () => {
    expect(excerpt(text(1, "hello\n  there", 0), ME)).toBe("hello there");
    expect(excerpt(text(1, "mine", 0, ME), ME)).toBe("You: \u2068mine\u2069");
    expect(excerpt({ ...text(1, "", 0), kind: "unreadable" }, ME)).toBe("Unreadable message");
    expect(excerpt({ ...text(1, "", 0), kind: "gap", until: 4 }, ME)).toBe("Messages missed");
  });

  it("shows an excerpt without direction controls, the message untouched", () => {
    const row = text(1, "\u202Eabc\u2069 d\u2066ef", 0);
    expect(excerpt(row, ME)).toBe("abc def");
    expect(excerpt({ ...row, senderUserId: ME }, ME)).toBe("You: \u2068abc def\u2069");
    expect(row).toEqual(text(1, "\u202Eabc\u2069 d\u2066ef", 0));
  });

  it("counts the other user's devices in the group held", () => {
    expect(peerDevices(info())).toBe(2);
    expect(peerDevices(info({ memberDevices: [{ userId: ME, devices: 1 }] }))).toBe(0);
    expect(peerDevices(info({ memberDevices: null }))).toBeNull();
    expect(BOB).not.toBe(ME);
  });
});
