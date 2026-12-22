// SPDX-License-Identifier: AGPL-3.0-or-later

// jsdom lays nothing out: every height is 0. These tests give the DM's view
// a layout of its own, enough for its scrolling: rows of different heights
// one under the other, a scroll position bounded by the content, and a
// scroll event after each change of it.

import { vi } from "vitest";

const GAP = 8;
/** A button or a sentence above or below the rows. */
const EDGE = 40;
const DAY = 30;

/** The height of a message: by its number, and longer for a longer text. */
function rowHeight(row: Element): number {
  const body = row.querySelector(".bubble")?.textContent ?? "";
  const seq = Number(/^m(\d+)/.exec(body)?.[1] ?? 0);
  return row.classList.contains("day") ? DAY : 40 + (seq % 5) * 25 + 20 * Math.floor(body.length / 20);
}

export interface Layout {
  scroller: HTMLElement;
  /** Scrolls as the user does. */
  scrollTo(top: number): void;
  toEnd(): void;
  /** Scrolled as far down as the content goes. */
  atEnd(): boolean;
  /** The first message in sight, and where it stands in the view. */
  eye(): { text: string; at: number };
  /** Where a message stands in the view, if it is among the rows. */
  place(text: string): number | null;
}

/** Lays out the view shown now, `viewport` pixels high. Undone by `vi.restoreAllMocks`. */
export function layOut(viewport: number): Layout {
  const scroller = document.querySelector(".scroller") as HTMLElement;
  let top = 0;

  type Places = { rows: Map<Element, { top: number; height: number }>; height: number };
  // Laid out again only once something changed, as a browser does.
  let laidOut: Places | null = null;
  const changes = new MutationObserver(() => {
    laidOut = null;
  });
  changes.observe(scroller, { subtree: true, childList: true, characterData: true });

  /** Every row's place in the content, and the content's height. */
  function place(): Places {
    if (changes.takeRecords().length > 0) {
      laidOut = null;
    }
    laidOut ??= compute();
    return laidOut;
  }

  function compute(): Places {
    const rows = new Map<Element, { top: number; height: number }>();
    let y = 0;
    for (const child of scroller.children) {
      if (child.tagName !== "OL") {
        y += EDGE;
        continue;
      }
      for (const row of child.children) {
        const height = rowHeight(row);
        rows.set(row, { top: y, height });
        y += height + GAP;
      }
    }
    return { rows, height: y };
  }
  const bounded = (value: number): number =>
    Math.max(0, Math.min(value, place().height - viewport));

  Object.defineProperties(scroller, {
    clientHeight: { configurable: true, get: () => viewport },
    scrollHeight: { configurable: true, get: () => Math.max(viewport, place().height) },
    scrollTop: {
      configurable: true,
      get: () => bounded(top),
      set: (value: number) => {
        const before = bounded(top);
        top = bounded(value);
        if (top !== before) {
          setTimeout(() => scroller.dispatchEvent(new Event("scroll")), 0);
        }
      },
    },
  });
  // The scroller itself stands 100 pixels below the top of the window.
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
    if (this === scroller) {
      return new DOMRect(0, 100, 800, viewport);
    }
    const found = place().rows.get(this);
    return found === undefined
      ? new DOMRect()
      : new DOMRect(0, 100 + found.top - bounded(top), 800, found.height);
  });

  const messages = (): [string, number, number][] =>
    [...place().rows]
      .filter(([row]) => row.classList.contains("message"))
      .map(([row, { top: y, height }]) => [
        /^m\d+/.exec(row.querySelector(".bubble")?.textContent ?? "")?.[0] ?? "",
        y - bounded(top),
        height,
      ]);
  return {
    scroller,
    scrollTo: (value) => {
      scroller.scrollTop = value;
    },
    toEnd: () => {
      scroller.scrollTop = scroller.scrollHeight;
    },
    atEnd: () => scroller.scrollTop + viewport >= scroller.scrollHeight,
    eye: () => {
      const [body, at] = messages().find(([, y, height]) => y + height > 0) ?? ["", 0];
      return { text: body, at };
    },
    place: (body) => messages().find(([text]) => text === body)?.[1] ?? null,
  };
}
