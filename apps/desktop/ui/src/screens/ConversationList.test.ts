// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { ConversationSummary } from "../lib/api";
import {
  conversations,
  forgetConversations,
  openDm,
  refreshConversations,
} from "../lib/conversations.svelte";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { session } from "../lib/session.svelte";
import { BOB, DM, ME, info, text } from "../test/conversations";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import ConversationList from "./ConversationList.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const CLARA = "00000000-0000-7000-8000-0000000000c1";
const OTHER_DM = "00000000-0000-7000-8000-00000000c002";
const now = Date.now();

let list: ConversationSummary[];

beforeEach(() => {
  resetCommands();
  forgetConversations();
  setLocale("en");
  nav.view = "conversations";
  nav.conversation = null;
  session.account = {
    userId: ME,
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: false,
  };
  list = [
    { conversation: info(), last: text(4, "older one", now - 60_000, ME), unread: 0 },
    {
      conversation: info({
        conversationId: OTHER_DM,
        peerId: CLARA,
        peerHandle: "clara",
        peerDisplayName: "Clara",
      }),
      last: text(9, "latest", now),
      unread: 3,
    },
  ];
  onCommand("conversations", () => list);
});

describe("the list", () => {
  it("puts the latest activity first, with excerpts and unread messages", async () => {
    render(ConversationList);
    await refreshConversations();

    const rows = await screen.findAllByRole("button");
    expect(rows.map((row) => row.querySelector(".name")?.textContent)).toEqual(["Clara", "Bob"]);
    expect(rows[0]?.textContent).toContain("latest");
    expect(rows[0]?.textContent).toContain("unread: 3");
    expect(rows[1]?.textContent).toContain("You: \u2068older one\u2069");
    expect(rows.map((row) => row.querySelector(".handle")?.textContent)).toEqual(["@clara", "@bob"]);
  });

  it("isolates an excerpt from the rest of its line", async () => {
    list = [{ conversation: info(), last: text(1, "\u202Eabc", 0), unread: 3 }];
    render(ConversationList);
    await refreshConversations();
    const row = await screen.findByRole("button");
    expect(row.querySelector("bdi.excerpt")?.textContent?.trim()).toBe("abc");
  });

  it("shows names without direction controls", async () => {
    list = [
      {
        conversation: info({ peerDisplayName: "\u2069\u202EBob", peerHandle: "\u202Ebob" }),
        last: null,
        unread: 0,
      },
    ];
    render(ConversationList);
    await refreshConversations();
    const row = await screen.findByRole("button");
    expect(row.querySelector(".name")?.textContent).toBe("Bob");
    expect(row.querySelector(".handle")?.textContent).toBe("@bob");
    expect(row.querySelector(".avatar")?.textContent).toBe("B");
  });

  it("opens a conversation", async () => {
    render(ConversationList);
    await refreshConversations();
    await fireEvent.click(await screen.findByRole("button", { name: /^Bob/ }));
    expect(nav.conversation).toBe(DM);
    expect(screen.getByRole("button", { name: /^Bob/ }).getAttribute("aria-current")).toBe("page");
  });

  it("shows a conversation's state in place of its excerpt", async () => {
    list = [
      {
        conversation: info({ state: "broken_by_alarm", openAlarms: ["identity_changed"] }),
        last: text(4, "hidden", now),
        unread: 0,
      },
    ];
    render(ConversationList);
    await refreshConversations();
    const row = await screen.findByRole("button", { name: /^Bob/ });
    expect(row.textContent).toContain("Security alarm");
    expect(row.textContent).not.toContain("hidden");
    expect(row.querySelector(".pill")?.className).toContain("alarm");
  });

  it("says when there is none", async () => {
    list = [];
    render(ConversationList);
    await refreshConversations();
    expect(await screen.findByText(/No conversation yet/)).toBeTruthy();
  });

  it("is read once more when asked during a reading, never twice at once", async () => {
    await Promise.all([refreshConversations(), refreshConversations(), refreshConversations()]);
    expect(callsTo("conversations")).toHaveLength(2);
    expect(conversations.list).toHaveLength(2);
  });
});

describe("opening a DM with a friend", () => {
  it("opens the one listed", async () => {
    await refreshConversations();
    expect(await openDm(BOB)).toBeNull();
    expect(nav.conversation).toBe(DM);
    expect(callsTo("create_dm")).toEqual([]);
  });

  it("creates it when there is none", async () => {
    const NEW = "00000000-0000-7000-8000-00000000c003";
    onCommand("create_dm", () => NEW);
    await refreshConversations();
    expect(await openDm("00000000-0000-7000-8000-0000000000e0")).toBeNull();
    expect(callsTo("create_dm")).toEqual([{ userId: "00000000-0000-7000-8000-0000000000e0" }]);
    expect(nav.conversation).toBe(NEW);
  });

  it("gives the refusal back", async () => {
    onCommand("create_dm", () => {
      throw { code: "not_friends" };
    });
    await refreshConversations();
    expect(await openDm("00000000-0000-7000-8000-0000000000e0")).toEqual({ code: "not_friends" });
  });
});
