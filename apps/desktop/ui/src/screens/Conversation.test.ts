// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ConversationInfo, MessageRow } from "../lib/api";
import { conversationChanged, forgetConversations } from "../lib/conversations.svelte";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { WINDOW_MAX } from "../lib/rows";
import { session } from "../lib/session.svelte";
import { BOB, DM, ME, info, text } from "../test/conversations";
import { layOut, type Layout } from "../test/layout";
import { shellRowsAtMost } from "../test/shell";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Keyed from "../test/Keyed.svelte";
import Conversation from "./Conversation.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const today = new Date();
today.setHours(10, 0, 0, 0);
const at = today.getTime();
const yesterday = at - 86_400_000;

let shown: ConversationInfo;
let rows: MessageRow[];

beforeEach(() => {
  resetCommands();
  forgetConversations();
  setLocale("en");
  session.screen = "home";
  session.offline = false;
  session.connected = false;
  session.account = {
    userId: ME,
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: false,
  };
  shown = info();
  rows = [text(1, "hello", yesterday), text(2, "mine", at, ME)];
  onCommand("conversation_window", () => ({
    conversation: shown,
    messages: rows,
    lastSeq: rows.at(-1)?.seq ?? null,
  }));
  onCommand("conversations", () => []);
  onCommand("mark_read", () => undefined);
  onCommand("user_trust", () => ({
    userId: BOB,
    safetyNumber: "0".repeat(60),
    qrPayload: "00",
    level: "verified",
  }));
});

afterEach(() => {
  vi.restoreAllMocks();
});

async function open(): Promise<void> {
  render(Conversation, { id: DM });
  await screen.findByText("hello");
}

/**
 * A DM longer than what the interface keeps, read from a shell that gives at
 * most its own number of rows, however many are asked.
 */
describe("a long DM", () => {
  const LENGTH = 1200;
  let last: number;
  /** A row whose text changed since. */
  let longer: { row: string; text: string } | null;

  function range(from: number, to: number): MessageRow[] {
    const first = Math.max(1, from);
    return Array.from({ length: Math.max(0, Math.min(last, to) - first + 1) }, (_, index) =>
      line(first + index),
    );
  }

  /** Eight messages a day, so that days separate them. */
  function line(seq: number): MessageRow {
    const body = `m${seq}`;
    return text(
      seq,
      longer?.row === body ? longer.text : body,
      at - (LENGTH - seq) * 3 * 3_600_000,
    );
  }

  function read(args: Record<string, unknown> | undefined): MessageRow[] {
    const { before, after, limit } = args as { before?: number | null; after?: number; limit: number };
    const given = Math.min(limit, shellRowsAtMost());
    if (after !== undefined) {
      return range(after + 1, after + given);
    }
    const end = before == null ? last : before - 1;
    return range(end - given + 1, end);
  }

  /** What the shell answers, the number of the conversation's last row included. */
  const windowed = (args: Record<string, unknown> | undefined): unknown => ({
    conversation: shown,
    messages: read(args),
    lastSeq: last,
  });

  const bubbles = (): string[] =>
    [...document.querySelectorAll("li.message .bubble")].map((bubble) => bubble.textContent ?? "");
  const older = (): HTMLElement | null => screen.queryByText("Earlier messages");
  const newer = (): HTMLElement | null => screen.queryByText("Later messages");
  const start = (): HTMLElement | null =>
    screen.queryByText("The beginning of this conversation on this device.");

  async function openAndClimb(pages: number): Promise<HTMLElement> {
    render(Conversation, { id: DM });
    await vi.waitFor(() => expect(bubbles()).toHaveLength(100));
    await settled();
    for (let page = 1; page <= pages; page += 1) {
      await fireEvent.click(older() as HTMLElement);
      await vi.waitFor(() => expect(bubbles()[0]).toBe(`m${LENGTH - 99 - page * 100}`));
      await settled();
    }
    return document.querySelector(".scroller") as HTMLElement;
  }

  /** Lets the view finish what it was doing: it reads one page at a time. */
  const settled = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

  /** A message arrives: the view reads itself again. */
  async function arrives(): Promise<void> {
    const reads = callsTo("conversation_window").length;
    last += 1;
    conversationChanged(DM);
    await vi.waitFor(() => expect(callsTo("conversation_window").length).toBeGreaterThan(reads));
    await settled();
  }

  beforeEach(() => {
    last = LENGTH;
    longer = null;
    onCommand("conversation_window", (args) => windowed(args));
    onCommand("messages", read);
  });

  /** Back at the bottom, whatever must be read again on the way. */
  async function descend(scroller: HTMLElement): Promise<void> {
    Object.defineProperty(scroller, "scrollHeight", { configurable: true, value: 1000 });
    for (let turn = 0; turn < 3; turn += 1) {
      scroller.scrollTop = 1000;
      await fireEvent.scroll(scroller);
      await settled();
    }
    expect(bubbles().at(-1)).toBe("m1200");
  }

  it("read again at the bottom, never takes what it holds for the beginning", async () => {
    await descend(await openAndClimb(5));

    await arrives();
    expect(bubbles().at(-1)).toBe("m1201");
    expect(start()).toBeNull();
    const first = bubbles()[0];
    await fireEvent.click(older() as HTMLElement);
    await vi.waitFor(() => expect(bubbles()[0]).not.toBe(first));
  });

  it("read again after a send, never takes what it holds for the beginning", async () => {
    onCommand("send_text", () => {
      last += 1;
      return 7;
    });
    await descend(await openAndClimb(5));

    const composer = screen.getByRole("textbox");
    await fireEvent.input(composer, { target: { value: "hi" } });
    await fireEvent.keyDown(composer, { key: "Enter" });
    await vi.waitFor(() => expect(bubbles().at(-1)).toBe("m1201"));
    await settled();
    expect(start()).toBeNull();
    expect(older()).toBeTruthy();
  });

  it("read again far from the end, never takes what it holds for the end", async () => {
    await openAndClimb(10);
    expect(bubbles()[0]).toBe("m101");

    await arrives();
    expect(bubbles()[0]).toBe("m101");
    // Down to the message that arrived.
    for (let page = 0; page < 12 && newer() !== null; page += 1) {
      const end = bubbles().at(-1);
      await fireEvent.click(newer() as HTMLElement);
      await vi.waitFor(() => expect(newer() === null || bubbles().at(-1) !== end).toBe(true));
      await settled();
    }
    expect(bubbles().at(-1)).toBe("m1201");
  });

  it("is read once for each event, and once on arrival", async () => {
    await openAndClimb(0);
    const reads = (): number => callsTo("conversation_window").length;
    expect(reads()).toBe(1);
    for (let event = 1; event <= 3; event += 1) {
      await arrives();
      expect(reads()).toBe(1 + event);
    }
  });

  describe("under the eye", () => {
    const pause = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 5));
    const pages = (): number => callsTo("messages").length;

    async function openLaidOut(): Promise<Layout> {
      render(Conversation, { id: DM });
      const view = layOut(600);
      await vi.waitFor(() => expect(bubbles()).toHaveLength(100));
      await pause();
      return view;
    }

    /** One page further by `move`: the message in sight must not move. */
    async function further(view: Layout, move: () => unknown): Promise<void> {
      const before = pages();
      await move();
      const eye = view.eye();
      await vi.waitFor(() => expect(pages()).toBe(before + 1));
      await pause();
      expect(pages(), "one page at a time").toBe(before + 1);
      const place = view.place(eye.text);
      if (newer() === null && view.atEnd()) {
        // The end: the button below went, the view rests on the last message.
        expect(place).toBeGreaterThanOrEqual(eye.at);
        expect(place).toBeLessThanOrEqual(eye.at + 40);
      } else {
        expect({ ...eye, at: place }).toEqual(eye);
      }
    }

    it("stays in place all the way up, then all the way down", async () => {
      const view = await openLaidOut();
      while (older() !== null) {
        await further(view, () => view.scrollTo(50));
      }
      expect(bubbles()[0]).toBe("m1");
      expect(bubbles()).toHaveLength(WINDOW_MAX);

      while (newer() !== null) {
        await further(view, () => view.toEnd());
      }
      expect(bubbles().at(-1)).toBe("m1200");
      expect(bubbles()).toHaveLength(WINDOW_MAX);
    });

    it("stays in place from the buttons too", async () => {
      const view = await openLaidOut();
      view.scrollTo(900);
      await pause();
      for (let page = 0; page < 7; page += 1) {
        await further(view, () => (older() as HTMLElement).click());
        view.scrollTo(900);
        await pause();
      }
      let down = 0;
      for (; newer() !== null; down += 1) {
        view.scrollTo(view.scroller.scrollHeight - 1500);
        await pause();
        await further(view, () => (newer() as HTMLElement).click());
      }
      expect(down).toBeGreaterThanOrEqual(3);
      expect(bubbles().at(-1)).toBe("m1200");
    });

    it("stays in place when a message arrives while the history is read", async () => {
      const view = await openLaidOut();
      // In a window not full yet, in a full one, then far from the end.
      for (const climbed of [2, 4, 7]) {
        while (pages() < climbed) {
          await further(view, () => view.scrollTo(50));
        }
        const eye = view.eye();
        await arrives();
        await pause();
        expect({ ...eye, at: view.place(eye.text) }).toEqual(eye);
      }
    });

    it("loses no row to a message that arrives while older ones load", async () => {
      for (const first of ["page", "reading"]) {
        last = LENGTH;
        const view = await openLaidOut();
        const waiting: { what: string; go: () => void }[] = [];
        const held = (what: string, answer: () => unknown) => () =>
          new Promise((resolve) => waiting.push({ what, go: () => resolve(answer()) }));
        onCommand("messages", (args) => held("page", () => read(args))());
        onCommand("conversation_window", (args) =>
          held("reading", () => windowed(args))(),
        );
        view.scrollTo(50);
        await pause();
        const eye = view.eye();
        last += 1;
        conversationChanged(DM);
        await pause();
        waiting.sort((a) => (a.what === first ? -1 : 1));
        while (waiting.length > 0) {
          waiting.shift()?.go();
          await pause();
        }
        expect(bubbles()[0], `${first} first`).toBe("m1001");
        expect(bubbles().at(-1), `${first} first`).toBe("m1201");
        expect(bubbles()).toHaveLength(201);
        expect({ ...eye, at: view.place(eye.text) }).toEqual(eye);
        cleanup();
        vi.restoreAllMocks();
        onCommand("conversation_window", (args) => windowed(args));
        onCommand("messages", read);
      }
    });

    const offered = (): HTMLElement | null => screen.queryByText("New messages");

    /** Up by pages until the window holds `held` rows, then a little lower. */
    async function climb(view: Layout, held: number, firstRow: string): Promise<void> {
      while (bubbles().length < held || bubbles()[0] !== firstRow) {
        await further(view, () => view.scrollTo(50));
      }
      view.scrollTo(900);
      await pause();
    }

    for (const [where, held, firstRow] of [
      ["a few pages up", 300, "m901"],
      ["the window just full, its end still held", WINDOW_MAX, "m701"],
      ["the window full, its end dropped", WINDOW_MAX, "m501"],
    ] as const) {
      it(`offers what arrives while it reads higher up: ${where}`, async () => {
        shown = info({ unread: 0 });
        const view = await openLaidOut();
        await climb(view, held, firstRow);
        expect(offered(), "nothing new yet").toBeNull();

        const eye = view.eye();
        shown = info({ unread: 1 });
        await arrives();
        await pause();
        expect(offered(), "offered").toBeTruthy();
        expect({ ...eye, at: view.place(eye.text) }, "not moved").toEqual(eye);
        expect(callsTo("mark_read"), "unread until seen").toEqual([]);

        // The wheel still turns when the button is pressed, before the answer.
        onCommand("conversation_window", async (args) => {
          await pause();
          return windowed(args);
        });
        offered()?.click();
        view.scrollTo(view.scroller.scrollTop - 30);
        await vi.waitFor(() => expect(bubbles().at(-1)).toBe("m1201"));
        await pause();
        const place = view.place("m1201");
        expect(place, "the last message in sight").not.toBeNull();
        expect(place).toBeGreaterThanOrEqual(0);
        expect(place).toBeLessThan(600);
        expect(offered(), "seen").toBeNull();
        expect(callsTo("mark_read")).toEqual([{ conversationId: DM, seq: 1201 }]);
      });
    }

    it("offers what arrived until the last message is reached, by scrolling too", async () => {
      const view = await openLaidOut();
      await climb(view, WINDOW_MAX, "m501");
      await arrives();
      await pause();
      // Read again without anything new: still there.
      conversationChanged(DM);
      await pause();
      expect(offered()).toBeTruthy();
      while (newer() !== null) {
        expect(offered()).toBeTruthy();
        await further(view, () => view.toEnd());
      }
      view.toEnd();
      await pause();
      expect(bubbles().at(-1)).toBe("m1201");
      expect(offered()).toBeNull();
    });

    it("offers it again when the latest rows could not be read", async () => {
      const view = await openLaidOut();
      await climb(view, WINDOW_MAX, "m501");
      await arrives();
      await pause();
      onCommand("conversation_window", () => {
        throw { code: "internal" };
      });
      offered()?.click();
      await pause();
      expect(offered(), "still offered").toBeTruthy();
      onCommand("conversation_window", windowed);
      offered()?.click();
      await vi.waitFor(() => expect(bubbles().at(-1)).toBe("m1201"));
      await pause();
      expect(view.atEnd()).toBe(true);
      expect(offered()).toBeNull();
    });

    it("offers nothing for what arrives at the bottom", async () => {
      await openLaidOut();
      await arrives();
      await pause();
      expect(bubbles().at(-1)).toBe("m1201");
      expect(offered()).toBeNull();
    });

    for (const from of ["the bottom", "higher up"]) {
      it(`keeps the beginning that loaded while it was read again from ${from}`, async () => {
        last = 150;
        const view = await openLaidOut();
        if (from === "higher up") {
          view.scrollTo(400);
          await pause();
        }
        let answer = (): void => undefined;
        onCommand("conversation_window", (args) => {
          const messages = read(args);
          return new Promise((resolve) => {
            answer = () => resolve({ conversation: shown, messages, lastSeq: last });
          });
        });
        last += 1;
        conversationChanged(DM);
        await pause();
        view.scrollTo(50);
        await vi.waitFor(() => expect(bubbles()[0]).toBe("m1"));
        const stale = answer;
        onCommand("conversation_window", (args) => windowed(args));
        stale();
        await pause();
        expect(bubbles()[0]).toBe("m1");
        expect(bubbles().at(-1)).toBe("m151");
      });
    }

    it("stays in place when a row above it changes its height", async () => {
      const view = await openLaidOut();
      await further(view, () => view.scrollTo(50));
      const eye = view.eye();
      const above = bubbles()[bubbles().indexOf(eye.text) - 3] as string;
      const height = view.scroller.scrollHeight;
      longer = { row: above, text: `${above} ${"and more ".repeat(12)}` };
      await arrives();
      await pause();
      expect(view.scroller.scrollHeight).toBeGreaterThan(height);
      expect({ ...eye, at: view.place(eye.text) }).toEqual(eye);
    });

    it("follows what arrives at the bottom, once down to the end again", async () => {
      const view = await openLaidOut();
      for (let page = 0; page < 5; page += 1) {
        await further(view, () => view.scrollTo(50));
      }
      while (newer() !== null) {
        await further(view, () => view.toEnd());
      }
      view.toEnd();
      await pause();
      await arrives();
      await pause();
      expect(bubbles().at(-1)).toBe("m1201");
      expect(view.place("m1201")).toBeLessThan(600);
      expect(screen.queryByText("New messages")).toBeNull();
    });
  });
});

describe("a DM", () => {
  it("shows the other user, their handle and their devices in the group", async () => {
    await open();
    expect(screen.getByRole("heading", { name: "Bob" })).toBeTruthy();
    expect(screen.getByText(/@bob/).closest("p")?.textContent).toContain("@bob · 2 devices");
    expect(callsTo("conversation_window")[0]).toEqual({
      conversationId: DM,
      before: null,
      limit: 100,
    });
  });

  it("shows the names of the header without direction controls", async () => {
    shown = info({ peerDisplayName: "\u2069\u202EBob", peerHandle: "\u202Ebob" });
    await open();
    const heading = screen.getByRole("heading", { level: 1 });
    expect([heading.textContent, heading.title]).toEqual(["Bob", "Bob"]);
    const handle = heading.parentElement?.querySelector("p");
    expect([handle?.querySelector("bdi")?.textContent, handle?.title]).toEqual(["@bob", "@bob"]);
  });

  it("says, at its start, that a device added later lacks what came before", async () => {
    shown = info({ historyFromSeq: 7 });
    rows = [text(8, "hello", yesterday)];
    await open();
    expect(
      screen.getByText("Messages from before this device was added are not available here."),
    ).toBeTruthy();
    expect(screen.queryByText("The beginning of this conversation on this device.")).toBeNull();
  });

  it("says nothing of the kind on a device there from the start", async () => {
    await open();
    expect(screen.queryByText(/before this device was added/)).toBeNull();
    expect(screen.getByText("The beginning of this conversation on this device.")).toBeTruthy();
  });

  it("shows the rows by day, its own messages sent, with their time", async () => {
    await open();
    const log = screen.getByRole("log", { name: "Messages with \u2068Bob\u2069" });
    expect(within(log).getByText("Yesterday")).toBeTruthy();
    expect(within(log).getByText("Today")).toBeTruthy();
    const mine = within(log).getByText("mine").closest("li");
    expect(mine?.className).toContain("own");
    expect(mine?.textContent).toContain("· sent");
    expect(within(log).getByText("hello").closest("li")?.className).not.toContain("own");
  });

  it("shows gaps, recreations and unreadable messages as such", async () => {
    rows = [
      text(1, "hello", at),
      { ...text(2, "", at), kind: "unreadable" },
      { ...text(3, "", at), kind: "gap", until: 9 },
      {
        ...text(10, "", at),
        kind: "generation",
        generation: 1,
        cause: "restore",
        backupTakenAtMs: Date.UTC(2026, 10, 2, 12),
      },
      {
        ...text(11, "", at),
        kind: "generation",
        generation: 2,
        cause: "dead_group",
        backupTakenAtMs: null,
      },
    ];
    await open();
    expect(screen.getByText("Unreadable message: this device could not decrypt it.")).toBeTruthy();
    expect(screen.getByText("Messages missed.")).toBeTruthy();
    expect(screen.getByText("Conversation recreated · \u2068instance restored\u2069")).toBeTruthy();
    expect(screen.getByText(/Backup of .*2026\u2069\. Messages sent after that date may be missing\./)).toBeTruthy();
    expect(screen.getByText("Conversation recreated · \u2068no member could move it forward\u2069")).toBeTruthy();
  });

  it("never reads a text as markup", async () => {
    rows = [text(1, "<b>bold</b> <img src=x>", at)];
    render(Conversation, { id: DM });
    expect(await screen.findByText("<b>bold</b> <img src=x>")).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });

  it("marks the rows read up to the last when some are unread", async () => {
    shown = info({ unread: 1 });
    await open();
    await vi.waitFor(() => {
      expect(callsTo("mark_read")).toEqual([{ conversationId: DM, seq: 2 }]);
    });
  });

  it("marks nothing read while the window is in the background, then on focus", async () => {
    const focus = vi.spyOn(document, "hasFocus").mockReturnValue(false);
    shown = info({ unread: 1 });
    await open();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(callsTo("mark_read")).toEqual([]);

    focus.mockReturnValue(true);
    window.dispatchEvent(new Event("focus"));
    await vi.waitFor(() => {
      expect(callsTo("mark_read")).toEqual([{ conversationId: DM, seq: 2 }]);
    });
  });

  it("marks nothing read while the window is hidden, then once it shows", async () => {
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    shown = info({ unread: 1 });
    await open();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(callsTo("mark_read")).toEqual([]);

    visibility.mockReturnValue("visible");
    document.dispatchEvent(new Event("visibilitychange"));
    await vi.waitFor(() => {
      expect(callsTo("mark_read")).toEqual([{ conversationId: DM, seq: 2 }]);
    });
  });

  it("marks nothing read that arrives while the view is scrolled up", async () => {
    await open();
    const scroller = document.querySelector<HTMLElement>(".scroller");
    if (scroller === null) {
      throw new Error("no scroller");
    }
    Object.defineProperty(scroller, "scrollHeight", { configurable: true, value: 1000 });
    Object.defineProperty(scroller, "clientHeight", { configurable: true, value: 300 });
    scroller.scrollTop = 200;
    await fireEvent.scroll(scroller);

    shown = info({ unread: 1 });
    rows = [...rows, text(3, "while away", at + 60_000)];
    conversationChanged(DM);
    await screen.findByText("while away");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(callsTo("mark_read")).toEqual([]);
  });

  it("tries again a marking that failed, and counts it done only once it succeeded", async () => {
    let fails = 1;
    onCommand("mark_read", () => {
      if (fails > 0) {
        fails -= 1;
        throw { code: "internal" };
      }
      return undefined;
    });
    shown = info({ unread: 1 });
    await open();
    await vi.waitFor(
      () => {
        expect(callsTo("mark_read")).toEqual([
          { conversationId: DM, seq: 2 },
          { conversationId: DM, seq: 2 },
        ]);
      },
      { timeout: 4000 },
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(callsTo("mark_read")).toHaveLength(2);
  });

  it("never marks another DM, nor tries again, once it is left", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let refuse: () => void = () => undefined;
      onCommand(
        "mark_read",
        () =>
          new Promise((_resolve, reject) => {
            refuse = () => reject({ code: "internal" });
          }),
      );
      shown = info({ unread: 1 });
      // As the window does: another DM takes the place of this one.
      const other = "00000000-0000-7000-8000-00000000c002";
      const view = render(Keyed, { id: DM });
      await vi.waitFor(() => expect(callsTo("mark_read")).toHaveLength(1));
      shown = info({ conversationId: other, unread: 0 });
      await view.rerender({ id: other });
      refuse();
      await vi.advanceTimersByTimeAsync(0);
      expect(vi.getTimerCount(), "nothing planned").toBe(0);
      await vi.advanceTimersByTimeAsync(120_000);
      expect(callsTo("mark_read")).toEqual([{ conversationId: DM, seq: 2 }]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("marks nothing read when nothing is unread", async () => {
    await open();
    expect(callsTo("mark_read")).toEqual([]);
  });

  it("reads itself again when the conversation changes", async () => {
    await open();
    rows = [...rows, text(3, "new one", at)];
    conversationChanged(DM);
    expect(await screen.findByText("new one")).toBeTruthy();
  });

  it("opens the DM it continues", async () => {
    shown = info({ continuationOf: "00000000-0000-7000-8000-00000000c000" });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Open the previous conversation" }));
    expect(nav.conversation).toBe("00000000-0000-7000-8000-00000000c000");
  });
});

describe("the header's trust", () => {
  it("shows the level of the other user's key, read again on each connection", async () => {
    await open();
    expect(await screen.findByText("Verified on this device")).toBeTruthy();
    onCommand("user_trust", () => ({
      userId: BOB,
      safetyNumber: "0".repeat(60),
      qrPayload: "00",
      level: "key_changed",
    }));
    session.reloads += 1;
    expect(await screen.findByText("Key change seen")).toBeTruthy();
  });

  it("shows no level without a key trusted here", async () => {
    onCommand("user_trust", () => {
      throw { code: "trust_refused", detail: "no_key_pinned" };
    });
    await open();
    await vi.waitFor(() => {
      expect(callsTo("user_trust")).toHaveLength(1);
    });
    expect(screen.queryByText("Not verified")).toBeNull();
  });

  it("opens the trust screen from the Security button and from an alarm", async () => {
    shown = info({ state: "broken_by_alarm", openAlarms: ["identity_changed"] });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Security" }));
    expect(nav.trust).toBe(DM);
    nav.trust = null;
    await fireEvent.click(screen.getByRole("button", { name: "View" }));
    expect(nav.trust).toBe(DM);
  });
});

describe("the composer", () => {
  beforeEach(() => {
    onCommand("send_text", () => 7);
  });

  it("sends on Enter, the text cleared", async () => {
    await open();
    const box = screen.getByLabelText("Message to \u2068Bob\u2069");
    await fireEvent.input(box, { target: { value: "hi there" } });
    await fireEvent.keyDown(box, { key: "Enter" });

    await vi.waitFor(() => {
      expect(callsTo("send_text")).toEqual([{ conversationId: DM, text: "hi there" }]);
    });
    await vi.waitFor(() => {
      expect((box as HTMLTextAreaElement).value).toBe("");
    });
  });

  it("never sends on Shift+Enter nor while an input method composes", async () => {
    await open();
    const box = screen.getByLabelText("Message to \u2068Bob\u2069");
    await fireEvent.input(box, { target: { value: "かな" } });
    await fireEvent.keyDown(box, { key: "Enter", shiftKey: true });
    await fireEvent.keyDown(box, { key: "Enter", isComposing: true });
    await fireEvent.keyDown(box, { key: "Enter", keyCode: 229 });
    expect(callsTo("send_text")).toEqual([]);
  });

  it("counts the bytes near the limit and refuses a text too long", async () => {
    await open();
    const box = screen.getByLabelText("Message to \u2068Bob\u2069");
    await fireEvent.input(box, { target: { value: "é".repeat(30_000) } });
    expect(screen.getByText("60000 / 65532 bytes")).toBeTruthy();
    await fireEvent.input(box, { target: { value: "é".repeat(33_000) } });
    expect(box.getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByRole("button", { name: "Send" }).hasAttribute("disabled")).toBe(true);
  });

  it("shows a refusal of the send", async () => {
    onCommand("send_text", () => {
      throw { code: "message_refused", detail: "too_long" };
    });
    await open();
    const box = screen.getByLabelText("Message to \u2068Bob\u2069");
    await fireEvent.input(box, { target: { value: "hi" } });
    await fireEvent.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("The message is too long.")).toBeTruthy();
    expect((box as HTMLTextAreaElement).value).toBe("hi");
  });

  it("is closed where nothing can be sent", async () => {
    shown = info({ readOnly: true });
    await open();
    expect(screen.getByLabelText("Message to \u2068Bob\u2069").hasAttribute("disabled")).toBe(true);
    expect(screen.getByText("Nothing can be sent in this conversation.")).toBeTruthy();
  });
});

describe("a message of this device", () => {
  it("shows sending, then its row once delivered, never both", async () => {
    shown = info({
      outgoing: [{ localId: 9, text: "on its way", status: "sending", createdAtMs: at, failure: null }],
    });
    await open();
    expect(screen.getByText("on its way").closest("li")?.textContent).toContain("sending…");
    rows = [...rows, { ...text(3, "on its way", at, ME), localId: 9 }];
    conversationChanged(DM);
    await vi.waitFor(() => {
      expect(screen.getByText("on its way").closest("li")?.textContent).toContain("· sent");
    });
    expect(screen.getAllByText("on its way")).toHaveLength(1);
  });

  it("waits for the connection while the instance cannot be reached, then is sent", async () => {
    session.offline = true;
    shown = info({
      outgoing: [{ localId: 9, text: "later", status: "sending", createdAtMs: at, failure: null }],
    });
    await open();
    const line = screen.getByText("later").closest("li") as HTMLElement;
    expect(line.textContent).toContain("waiting for the connection");
    expect(line.textContent).not.toContain("sending…");
    session.offline = false;
    await vi.waitFor(() => {
      expect(line.textContent).toContain("sending…");
    });
  });

  it("failed: says why, retries", async () => {
    onCommand("retry_message", () => undefined);
    shown = info({
      outgoing: [
        { localId: 9, text: "lost", status: "failed", createdAtMs: at, failure: "failed_transient" },
      ],
    });
    await open();
    const line = screen.getByText("lost").closest("li");
    expect(line?.textContent).toContain("Not sent");
    expect(line?.textContent).toContain("Three attempts to send it failed.");
    await fireEvent.click(within(line as HTMLElement).getByRole("button", { name: "Retry" }));
    expect(callsTo("retry_message")).toEqual([{ conversationId: DM, localId: 9 }]);
  });

  it("refused for good: no retry, its text can be copied", async () => {
    onCommand("copy_text", () => undefined);
    shown = info({
      outgoing: [
        { localId: 9, text: "refused", status: "failed", createdAtMs: at, failure: "refused_permanently" },
      ],
    });
    await open();
    const line = screen.getByText("refused").closest("li") as HTMLElement;
    expect(within(line).queryByRole("button", { name: "Retry" })).toBeNull();
    await fireEvent.click(within(line).getByRole("button", { name: "Copy the text" }));
    expect(callsTo("copy_text")).toEqual([{ text: "refused" }]);
    expect(await screen.findByText("Text copied.")).toBeTruthy();
  });

  it("past the retention: says so, can be copied", async () => {
    shown = info({
      outgoing: [{ localId: 9, text: "old", status: "expired", createdAtMs: at, failure: null }],
    });
    await open();
    const line = screen.getByText("old").closest("li") as HTMLElement;
    expect(line.textContent).toContain("older than the time the instance keeps messages");
    expect(within(line).getByRole("button", { name: "Copy the text" })).toBeTruthy();
  });

  it("is deleted after a confirmation that says it may have been received", async () => {
    onCommand("discard_message", () => undefined);
    shown = info({
      outgoing: [
        { localId: 9, text: "lost", status: "failed", createdAtMs: at, failure: "failed_transient" },
      ],
    });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("deleted from this device");
    expect(dialog.textContent).toContain("may have been received");
    expect(callsTo("discard_message")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));

    expect(callsTo("discard_message")).toEqual([{ conversationId: DM, localId: 9 }]);
    expect(await screen.findByText("Message deleted from this device.")).toBeTruthy();
  });

  it("shows a refused action", async () => {
    onCommand("retry_message", () => {
      throw { code: "message_refused", detail: "expired" };
    });
    shown = info({
      outgoing: [
        { localId: 9, text: "lost", status: "failed", createdAtMs: at, failure: "failed_transient" },
      ],
    });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/can no longer be sent/)).toBeTruthy();
  });
});

describe("the banner", () => {
  it("shows the state of the conversation under its header", async () => {
    shown = info({ readOnly: true });
    await open();
    const banner = screen.getByText("Read only").closest("section") as HTMLElement;
    expect(banner.textContent).toContain("You are no longer friends: you can read, not write.");
    expect(banner.getAttribute("role")).toBe("status");
  });

  it("names the other user, and announces an alarm at once", async () => {
    shown = info({ state: "broken_by_alarm", openAlarms: ["identity_changed"] });
    await open();
    const banner = screen.getByText("Security alarm").closest("section") as HTMLElement;
    expect(banner.getAttribute("role")).toBe("alert");
    expect(banner.textContent?.replace(/[\u2068\u2069]/g, "")).toContain("Bob (@bob)'s key changed.");
  });

  it("gives the date from which messages are lost, when known", async () => {
    shown = info({ clientOutdatedSinceMs: 1, messagesLostFromMs: Date.UTC(2027, 0, 14, 12) });
    await open();
    expect(screen.getByText(/messages will be lost from .*2027/)).toBeTruthy();
  });

  it("retries a broken conversation", async () => {
    onCommand("retry_conversation", () => undefined);
    shown = info({ state: "broken_by_resyncs" });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(callsTo("retry_conversation")).toEqual([{ conversationId: DM }]);
    expect(await screen.findByText("Trying again.")).toBeTruthy();
  });

  it("recreates it once confirmed, after the retry failed", async () => {
    onCommand("recreate_conversation", () => undefined);
    shown = info({ state: "broken_by_resyncs", resyncRetry: "failed" });
    await open();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Recreate" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("may be missing for the others");
    expect(callsTo("recreate_conversation")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Recreate" }));
    expect(callsTo("recreate_conversation")).toEqual([{ conversationId: DM }]);
  });

  it("says that a read-only one cannot be recreated", async () => {
    shown = info({ state: "broken_by_resyncs", resyncRetry: "failed", readOnly: true });
    await open();
    expect(
      screen.getByText(
        "The new attempt failed. The conversation cannot be recreated while it is read-only.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/What remains is to recreate it/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Recreate" })).toBeNull();
  });

  it("says which key was kept while it waits for the instance, if known", async () => {
    const waiting = { state: "needs_recreation", recreatePinned: true, creationFailed: true } as const;
    for (const [recreateCause, sentence] of [
      ["identity_changed", /^You kept .*'s pinned key\. /],
      ["device_changed", /^You kept the pinned key of a device of /],
      [null, /^You kept the pinned key of .* or of one of their devices\. /],
    ] as const) {
      shown = info({ ...waiting, recreateCause });
      const { unmount } = render(Conversation, { id: DM });
      expect(await screen.findByText(sentence)).toBeTruthy();
      unmount();
    }
  });

  it("shows a refused retry", async () => {
    onCommand("retry_creation", () => {
      throw { code: "unreachable" };
    });
    shown = info({ state: "no_group", creationFailed: true });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(callsTo("retry_creation")).toEqual([{ conversationId: DM }]);
    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
  });

  it("opens the continuation", async () => {
    shown = info({ continuedBy: "00000000-0000-7000-8000-00000000c00a" });
    await open();
    await fireEvent.click(screen.getByRole("button", { name: "Open the continuation" }));
    expect(nav.conversation).toBe("00000000-0000-7000-8000-00000000c00a");
  });

  it("says when operations keep failing, with or without a banner", async () => {
    shown = info({ stalled: true });
    await open();
    expect(screen.getByText("Operations keep failing on this device.")).toBeTruthy();
  });

  it("lets messages wait while the group is prepared", async () => {
    shown = info({ state: "joining", memberDevices: null });
    await open();
    expect(screen.getByText("Preparing…")).toBeTruthy();
    expect(screen.getByLabelText("Message to \u2068Bob\u2069").hasAttribute("disabled")).toBe(false);
    expect(screen.getByText("Your messages will go once the conversation is ready.")).toBeTruthy();
  });

  it("shows nothing in a joined conversation with nothing to say", async () => {
    await open();
    expect(document.querySelector(".conversation section.banner")).toBeNull();
  });
});
