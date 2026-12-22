// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Friend, FriendLists } from "../lib/api";
import { forgetFriends, refreshFriends } from "../lib/friends.svelte";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { session } from "../lib/session.svelte";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Friends from "./Friends.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const day = Date.UTC(2026, 11, 15, 12);

function user(name: string, n: number): Friend {
  return {
    userId: `00000000-0000-7000-8000-00000000000${n}`,
    handle: name.toLowerCase(),
    displayName: name,
    sinceMs: day,
  };
}

const bob = user("Bob", 1);
const ines = user("Inès", 2);
const zoe = user("Zoé", 3);
const max = user("Max", 4);

let lists: FriendLists;

async function shown(): Promise<void> {
  render(Friends);
  await refreshFriends();
}

beforeEach(() => {
  resetCommands();
  forgetFriends();
  setLocale("en");
  session.screen = "home";
  session.account = {
    userId: "00000000-0000-7000-8000-0000000000aa",
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: false,
  };
  lists = { friends: [bob], received: [ines], sent: [zoe], blocked: [max] };
  onCommand("friends", () => lists);
});

describe("the names", () => {
  it("are shown without direction controls", async () => {
    lists.friends = [{ ...bob, displayName: "\u2069\u202EBob", handle: "\u202Ebob" }];
    await shown();
    const row = (await screen.findAllByRole("listitem"))[0];
    const name = row?.querySelector<HTMLElement>(".name");
    expect([name?.textContent, name?.title]).toEqual(["Bob", "Bob"]);
    expect(row?.querySelector(".avatar")?.textContent).toBe("B");
    const handle = row?.querySelector<HTMLElement>(".who .small");
    expect([handle?.querySelector("bdi")?.textContent, handle?.title]).toEqual(["@bob", "@bob"]);
  });
});

describe("adding a friend", () => {
  it("sends the handle typed, says so, and reads the list again", async () => {
    onCommand("send_friend_request", () => ({ userId: zoe.userId, outcome: "request_sent" }));
    await shown();
    const before = callsTo("friends").length;
    await fireEvent.input(screen.getByLabelText("Add a friend"), { target: { value: " Zoe " } });
    await fireEvent.click(screen.getByRole("button", { name: "Send the request" }));

    expect(await screen.findByText("Request sent to @\u2068zoe\u2069.")).toBeTruthy();
    expect(callsTo("send_friend_request")).toEqual([{ handle: "Zoe" }]);
    expect(callsTo("friends").length).toBe(before + 1);
    expect((screen.getByLabelText("Add a friend") as HTMLInputElement).value).toBe("");
  });

  it("says when a crossed request made you friends", async () => {
    onCommand("send_friend_request", () => ({ userId: ines.userId, outcome: "friends" }));
    await shown();
    await fireEvent.input(screen.getByLabelText("Add a friend"), { target: { value: "ines" } });
    await fireEvent.click(screen.getByRole("button", { name: "Send the request" }));

    expect(await screen.findByText(/had sent you a request too: you are now friends/)).toBeTruthy();
  });

  it("explains an unknown handle under the field", async () => {
    onCommand("send_friend_request", () => {
      throw { code: "not_found" };
    });
    await shown();
    await fireEvent.input(screen.getByLabelText("Add a friend"), { target: { value: "nobody" } });
    await fireEvent.click(screen.getByRole("button", { name: "Send the request" }));

    expect(await screen.findByText("No account has this handle on this instance.")).toBeTruthy();
    expect(screen.getByLabelText("Add a friend").getAttribute("aria-invalid")).toBe("true");
  });

  it("explains a limit reached", async () => {
    onCommand("send_friend_request", () => {
      throw { code: "rate_limited", retryAfterMs: 60_000 };
    });
    await shown();
    await fireEvent.input(screen.getByLabelText("Add a friend"), { target: { value: "zoe" } });
    await fireEvent.click(screen.getByRole("button", { name: "Send the request" }));

    expect(await screen.findByText(/Too many attempts/)).toBeTruthy();
  });

  it("never sends a request to oneself", async () => {
    await shown();
    await fireEvent.input(screen.getByLabelText("Add a friend"), { target: { value: "ANN" } });
    await fireEvent.click(screen.getByRole("button", { name: "Send the request" }));

    expect(await screen.findByText("This is your own handle.")).toBeTruthy();
    expect(callsTo("send_friend_request")).toEqual([]);
  });
});

describe("the tabs", () => {
  it("count each list and date each row", async () => {
    lists.friends = [bob, user("Carl", 5)];
    await shown();

    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((tab) => tab.textContent?.replace(/\s+/g, " ").trim())).toEqual([
      "Friends 2",
      "Requests received 1",
      "Requests sent 1",
      "Blocked 1",
    ]);
    const row = screen.getByText("Bob").closest("li");
    expect(row?.textContent).toContain("@bob");
    expect(row?.textContent).toContain("friends since");
    expect(row?.textContent).toContain("2026");
  });

  it("move with the arrow keys", async () => {
    await shown();
    const first = screen.getByRole("tab", { name: /^Friends/ });
    first.focus();
    await fireEvent.keyDown(first, { key: "ArrowRight" });

    const received = screen.getByRole("tab", { name: /^Requests received/ });
    expect(received.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(received);
    expect(within(screen.getByRole("tabpanel")).getByText("Inès")).toBeTruthy();
    await fireEvent.keyDown(received, { key: "End" });
    expect(within(screen.getByRole("tabpanel")).getByText("Max")).toBeTruthy();
  });

  it("say when a list is empty", async () => {
    lists.sent = [];
    await shown();
    await fireEvent.click(screen.getByRole("tab", { name: /^Requests sent/ }));

    expect(screen.getByText("No request waiting for an answer.")).toBeTruthy();
  });
});

describe("the actions", () => {
  it("accept a request received, then read the list again", async () => {
    onCommand("accept_friend_request", () => {
      lists = { ...lists, friends: [bob, ines], received: [] };
    });
    await shown();
    await fireEvent.click(screen.getByRole("tab", { name: /^Requests received/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Accept\u2069: \u2068Inès\u2069" }));

    expect(await screen.findByText("You are now friends with \u2068Inès\u2069.")).toBeTruthy();
    expect(callsTo("accept_friend_request")).toEqual([{ userId: ines.userId }]);
    expect(screen.getByText("No request received.")).toBeTruthy();
  });

  it("decline a request received, and cancel one sent", async () => {
    onCommand("remove_friend_request", () => undefined);
    await shown();
    await fireEvent.click(screen.getByRole("tab", { name: /^Requests received/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Decline\u2069: \u2068Inès\u2069" }));
    expect(await screen.findByText("Request declined.")).toBeTruthy();

    await fireEvent.click(screen.getByRole("tab", { name: /^Requests sent/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Cancel\u2069: \u2068Zoé\u2069" }));
    expect(await screen.findByText("Request cancelled.")).toBeTruthy();
    expect(callsTo("remove_friend_request")).toEqual([
      { userId: ines.userId },
      { userId: zoe.userId },
    ]);
  });

  it("unblock", async () => {
    onCommand("unblock", () => undefined);
    await shown();
    await fireEvent.click(screen.getByRole("tab", { name: /^Blocked/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Unblock\u2069: \u2068Max\u2069" }));

    expect(await screen.findByText("You no longer block \u2068Max\u2069.")).toBeTruthy();
    expect(callsTo("unblock")).toEqual([{ userId: max.userId }]);
  });

  it("ask before blocking, and do nothing when cancelled", async () => {
    onCommand("block", () => undefined);
    await shown();
    await fireEvent.click(screen.getByRole("tab", { name: /^Requests received/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Block\u2069: \u2068Inès\u2069" }));

    let dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("Block \u2068Inès\u2069?");
    expect(dialog.textContent).toContain("stays readable");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(callsTo("block")).toEqual([]);

    await fireEvent.click(screen.getByRole("button", { name: "\u2068Block\u2069: \u2068Inès\u2069" }));
    dialog = screen.getByRole("alertdialog");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Block" }));
    expect(await screen.findByText("You now block \u2068Inès\u2069.")).toBeTruthy();
    expect(callsTo("block")).toEqual([{ userId: ines.userId }]);
  });

  it("ask before removing a friend, saying the conversation stays readable", async () => {
    onCommand("remove_friend", () => undefined);
    await shown();
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Remove\u2069: \u2068Bob\u2069" }));

    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("Remove \u2068Bob\u2069 from your friends?");
    expect(dialog.textContent).toContain("stays readable");
    expect(callsTo("remove_friend")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));

    expect(await screen.findByText("\u2068Bob\u2069 is no longer one of your friends.")).toBeTruthy();
    expect(callsTo("remove_friend")).toEqual([{ userId: bob.userId }]);
  });

  it("show a refusal, and read the list again all the same", async () => {
    onCommand("accept_friend_request", () => {
      throw { code: "not_found" };
    });
    await shown();
    const before = callsTo("friends").length;
    await fireEvent.click(screen.getByRole("tab", { name: /^Requests received/ }));
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Accept\u2069: \u2068Inès\u2069" }));

    expect(await screen.findByText("Not found.")).toBeTruthy();
    expect(callsTo("friends").length).toBe(before + 1);
  });
});

describe("writing to a friend", () => {
  it("opens the DM", async () => {
    onCommand("conversations", () => []);
    onCommand("create_dm", () => "00000000-0000-7000-8000-00000000c009");
    await shown();
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Message\u2069: \u2068Bob\u2069" }));

    await vi.waitFor(() => {
      expect(nav.conversation).toBe("00000000-0000-7000-8000-00000000c009");
    });
    expect(nav.view).toBe("conversations");
    expect(callsTo("create_dm")).toEqual([{ userId: bob.userId }]);
  });

  it("shows why it cannot", async () => {
    onCommand("create_dm", () => {
      throw { code: "unreachable" };
    });
    await shown();
    await fireEvent.click(screen.getByRole("button", { name: "\u2068Message\u2069: \u2068Bob\u2069" }));
    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
  });
});

describe("a list that cannot be read", () => {
  it("says so", async () => {
    onCommand("friends", () => {
      throw { code: "unreachable" };
    });
    await shown();

    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
  });

  it("keeps the window signed in when the sync stopped", async () => {
    onCommand("friends", () => {
      throw { code: "sync_stopped" };
    });
    await shown();

    expect(await screen.findByText(/Messaging stopped on this device/)).toBeTruthy();
    expect(session.screen).toBe("home");
  });
});
