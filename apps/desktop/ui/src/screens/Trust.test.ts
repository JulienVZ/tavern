// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { AlarmItem, ConversationInfo, TrustEvent, UserTrust } from "../lib/api";
import { conversationChanged, forgetConversations } from "../lib/conversations.svelte";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { session } from "../lib/session.svelte";
import { BOB, DM, ME, info } from "../test/conversations";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Trust from "./Trust.svelte";
import dialogSource from "../lib/ConfirmDialog.svelte?raw";
import trustSource from "./Trust.svelte?raw";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const NUMBER = "371059284605518743206198720453882614917013652709345602831847";
const SEEN = Date.UTC(2026, 11, 14, 21, 41);
const DEVICE = "0a1b2c3d-4e5f-7000-8000-000000000001";

let shown: ConversationInfo;
let trust: UserTrust;
let alarms: AlarmItem[];
let history: TrustEvent[];

beforeEach(() => {
  resetCommands();
  forgetConversations();
  setLocale("en");
  nav.view = "conversations";
  nav.conversation = DM;
  nav.trust = DM;
  session.accountAlarm = false;
  session.account = {
    userId: ME,
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: false,
  };
  shown = info();
  trust = { userId: BOB, safetyNumber: NUMBER, qrPayload: "00", level: "unverified" };
  alarms = [];
  history = [{ atMs: Date.UTC(2026, 10, 2, 12), kind: "identity_pinned", deviceId: null }];
  onCommand("conversation", () => shown);
  onCommand("user_trust", () => trust);
  onCommand("trust_qr", () => ({ size: 1, rows: ["1"] }));
  onCommand("user_devices", () => [
    { deviceId: DEVICE, pinnedAtMs: Date.UTC(2026, 10, 2, 12), changesSeenAtMs: [SEEN] },
  ]);
  onCommand("trust_history", () => history);
  onCommand("conversation_alarms", () => alarms);
});

async function open(): Promise<void> {
  render(Trust, { id: DM });
  await screen.findByText("Safety number");
}

describe("the trust screen", () => {
  it("names the other user and goes back to the conversation", async () => {
    await open();
    expect(plain(screen.getByRole("heading", { level: 1 }).textContent)).toBe("Security · Bob (@bob)");
    await fireEvent.click(screen.getByRole("button", { name: /Conversation with \u2068Bob\u2069/ }));
    expect(nav.trust).toBeNull();
    expect(nav.conversation).toBe(DM);
  });

  it("shows the safety number in 12 groups of 5 digits, and its QR code as elements", async () => {
    await open();
    const number = screen.getByRole("list", { name: /Safety number with/ });
    const groups = within(number).getAllByRole("listitem").map((item) => item.textContent);
    expect(groups).toHaveLength(12);
    expect(groups[0]).toBe("37105");
    expect(groups[11]).toBe("31847");
    expect(screen.getByRole("img", { name: /QR code of the safety number/ }).tagName).toBe("svg");
    expect(callsTo("trust_qr")).toEqual([{ userId: BOB }]);
  });

  it("marks the number verified once confirmed, then reads the level again", async () => {
    onCommand("mark_verified", () => {
      trust = { ...trust, level: "verified" };
      history = [{ atMs: Date.UTC(2026, 11, 2, 12), kind: "verified", deviceId: null }, ...history];
    });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Mark as verified" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("60 digits");
    expect(callsTo("mark_verified")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Mark as verified" }));

    expect(callsTo("mark_verified")).toEqual([{ userId: BOB }]);
    expect(await screen.findByText(/Verified on this device on .*2026/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mark as verified" })).toBeNull();
  });

  it("says the mark is suspended while a key changed", async () => {
    trust = { ...trust, level: "key_changed" };
    await open();
    expect(screen.getByText(/The “verified” mark is suspended/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mark as verified" })).toBeNull();
  });

  it("asks to compare again after a reset", async () => {
    trust = { ...trust, level: "repinned" };
    await open();
    expect(screen.getByText(/pinned again after this device was reset/)).toBeTruthy();
  });

  it("hides the mark and warns while the account's alarm is open", async () => {
    session.accountAlarm = true;
    await open();
    expect(screen.getByText(/The account's alarm is open/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mark as verified" })).toBeNull();
  });

  it("lists the devices pinned, by the start of their identifier", async () => {
    await open();
    const line = screen.getByText("Device \u20680a1b2c3d\u2069").closest("li") as HTMLElement;
    expect(line.textContent).toMatch(/pinned on .*2026\u2069 · key changed on .*2026/);
  });

  it("shows the history, latest first", async () => {
    history = [
      { atMs: SEEN, kind: "identity_change_seen", deviceId: null },
      { atMs: Date.UTC(2026, 11, 2, 12), kind: "verified", deviceId: null },
      { atMs: Date.UTC(2026, 10, 2, 12), kind: "identity_pinned", deviceId: null },
    ];
    await open();
    const items = within(screen.getByRole("list", { name: "Security history" }))
      .getAllByRole("listitem")
      .map((item) => plain(item.querySelector("span")?.textContent));
    expect(items).toEqual([
      "Another key served by the instance (not accepted)",
      "Number verified on this device",
      "Bob (@bob)'s key pinned",
    ]);
  });

  it("is read again when the conversation changes", async () => {
    await open();
    trust = { ...trust, level: "verified" };
    conversationChanged(DM);
    expect(await screen.findByText("Verified on this device.")).toBeTruthy();
  });
});

/** A text as read, without the isolates around the names in it. */
function plain(text: string | null | undefined): string {
  return (text ?? "").replace(/[\u2068\u2069]/g, "");
}

describe("the other user's handle", () => {
  it("stands by the name in the title, the number, the devices and the confirmation", async () => {
    await open();
    expect(plain(screen.getByRole("heading", { level: 1 }).textContent)).toBe(
      "Security · Bob (@bob)",
    );
    expect(plain(screen.getByRole("list", { name: /Safety number/ }).getAttribute("aria-label"))).toContain(
      "Bob (@bob)",
    );
    expect(plain(screen.getByText(/Compare it with/).textContent)).toContain("Bob (@bob)");
    expect(plain(screen.getByRole("heading", { name: /Devices of/ }).textContent)).toBe(
      "Devices of Bob (@bob)",
    );
    await fireEvent.click(screen.getByRole("button", { name: "Mark as verified" }));
    const dialog = screen.getByRole("alertdialog");
    expect(plain(dialog.textContent)).toContain("Mark Bob (@bob) as verified?");
  });

  it("stands by the name in an alarm", async () => {
    shown = info({ state: "broken_by_alarm", openAlarms: ["identity_changed"] });
    alarms = [{ kind: "identity_changed", userId: BOB, deviceId: null, atMs: SEEN, lifted: false }];
    trust = { ...trust, level: "key_changed" };
    await open();
    expect(plain(screen.getByRole("heading", { level: 2, name: /served another key/ }).textContent)).toContain(
      "Bob (@bob)",
    );
  });

  it("is the name when the user has no display name", async () => {
    shown = info({ peerDisplayName: null });
    await open();
    expect(plain(screen.getByRole("heading", { level: 1 }).textContent)).toBe("Security · @bob");
  });

  it("is never cut short in the title: a long one wraps", () => {
    const head = /\.head h1\s*\{[^}]*\}/g;
    const rules = trustSource.match(head) ?? [];
    expect(rules.length).toBeGreaterThan(0);
    for (const rule of rules) {
      expect(rule).not.toMatch(/ellipsis|nowrap/);
    }
    expect(rules.join("")).toMatch(/overflow-wrap:\s*anywhere/);
  });

  it("wraps everywhere else on the screen and in its confirmation, never overflows", () => {
    expect(trustSource).toMatch(/\.body\s*\{[^}]*overflow-wrap:\s*anywhere/);
    expect(dialogSource).toMatch(/\.dialog\s*\{[^}]*overflow-wrap:\s*anywhere/);
  });
});

describe("a changed key", () => {
  beforeEach(() => {
    shown = info({ state: "broken_by_alarm", openAlarms: ["identity_changed"] });
    alarms = [{ kind: "identity_changed", userId: BOB, deviceId: null, atMs: SEEN, lifted: false }];
    trust = { ...trust, level: "key_changed" };
  });

  it("is explained, and the pinned key kept", async () => {
    onCommand("keep_pinned_key", () => {
      alarms = [{ ...(alarms[0] as AlarmItem), lifted: true }];
      shown = info({ state: "needs_recreation", recreatePinned: true });
    });
    await open();
    const card = screen.getByRole("heading", { name: /served another key for/ }).closest("section");
    expect(card?.textContent).toContain("never changes key");
    expect(card?.textContent).toContain("do it in each of them");
    expect(card?.textContent).toContain("tell the instance's administrator");
    expect(card?.textContent).not.toContain("Lift");
    await fireEvent.click(screen.getByRole("button", { name: "Keep the pinned key" }));

    expect(callsTo("keep_pinned_key")).toEqual([
      { conversationId: DM, userId: BOB, alarm: "identity_changed" },
    ]);
    expect(await screen.findByText("Recreating with the pinned keys.")).toBeTruthy();
  });

  it("waits for the instance when the recreation was refused", async () => {
    alarms = [{ ...(alarms[0] as AlarmItem), lifted: true }];
    shown = info({ state: "needs_recreation", recreatePinned: true, creationFailed: true });
    await open();
    expect(screen.getByText(/Waiting: the instance still serves the other key/)).toBeTruthy();
  });

  it("of a device: never speaks of the user's key", async () => {
    alarms = [{ kind: "device_changed", userId: BOB, deviceId: DEVICE, atMs: SEEN, lifted: false }];
    onCommand("keep_pinned_key", () => undefined);
    await open();
    const card = screen.getByRole("heading", { name: /A device of .* changed its key/ }).closest("section");
    expect(card?.textContent).not.toContain("served another key for Bob");
    await fireEvent.click(screen.getByRole("button", { name: "Keep the pinned key" }));
    expect(callsTo("keep_pinned_key")).toEqual([
      { conversationId: DM, userId: BOB, alarm: "device_changed" },
    ]);
  });
});

describe("another alarm", () => {
  beforeEach(() => {
    shown = info({ state: "broken_by_alarm", openAlarms: ["invalid_commit"] });
    alarms = [{ kind: "invalid_commit", userId: null, deviceId: null, atMs: SEEN, lifted: false }];
  });

  it("has its own text and is lifted", async () => {
    onCommand("lift_alarm", () => {
      alarms = [{ ...(alarms[0] as AlarmItem), lifted: true }];
      return alarms;
    });
    await open();
    expect(screen.getByText(/let through an invalid change of the group/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Keep the pinned key" })).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Lift the alarm" }));
    expect(callsTo("lift_alarm")).toEqual([{ conversationId: DM }]);
    expect(await screen.findByText("Alarm lifted.")).toBeTruthy();
    await vi.waitFor(() => {
      expect(screen.queryByRole("button", { name: "Lift the alarm" })).toBeNull();
    });
  });

  it("says why it cannot be lifted", async () => {
    onCommand("lift_alarm", () => {
      throw { code: "trust_refused", detail: "keep_the_pinned_key" };
    });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Lift the alarm" }));
    expect(await screen.findByText(/keep the pinned key first/)).toBeTruthy();
  });
});

describe("the focus", () => {
  it("lands on the way back when the screen opens", async () => {
    const { openTrust } = await import("../lib/nav.svelte");
    openTrust(DM);
    await open();
    await vi.waitFor(() => {
      expect(document.activeElement?.id).toBe(`trust-back-${DM}`);
    });
  });
});
