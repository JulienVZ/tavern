// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import config from "../../src-tauri/tauri.conf.json";
import tabs from "./lib/Tabs.svelte?raw";

// The layout is checked by hand at the window's smallest size, light and
// dark, in English and French, with names and handles of the longest
// length (manual check of task 12): nothing cut, nothing over its box.

describe("the window", () => {
  it("is never smaller than the size the layout is checked at", () => {
    const main = config.app.windows.find((window) => window.label === "main");
    expect(main?.minWidth).toBe(940);
    expect(main?.minHeight).toBe(600);
  });

  it("keeps tabs on one line, scrolled sideways when narrow", () => {
    expect(tabs).not.toMatch(/flex-wrap:\s*wrap/);
    expect(tabs).toMatch(/overflow-x:\s*auto/);
    expect(tabs).toMatch(/white-space:\s*nowrap/);
  });
});
