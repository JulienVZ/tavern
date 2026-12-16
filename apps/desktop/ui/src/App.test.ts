// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { render, screen } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App.svelte";
import { setLocale } from "./lib/i18n";
import { session } from "./lib/session.svelte";
import { callsTo, onCommand, resetCommands } from "./test/tauri";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("./test/tauri")).invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: () => Promise.resolve(() => undefined) }));

beforeEach(() => {
  resetCommands();
  setLocale("en");
  session.screen = "starting";
  session.startupError = null;
});

describe("the start of the window", () => {
  it("shows only the error when another window holds the profile", async () => {
    onCommand("startup_check", () => {
      throw { code: "profile_in_use" };
    });
    render(App);

    expect(await screen.findByRole("alert")).toHaveProperty(
      "textContent",
      "Tavern is already open with this profile in another window. Use that window, or close it first.",
    );
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(callsTo("startup_check")).toHaveLength(1);
  });

  it("shows the instance screen once it holds its profile", async () => {
    onCommand("startup_check", () => undefined);
    render(App);

    expect(await screen.findByText("Connect to an instance")).toBeTruthy();
  });

  it("shows the profile's theme before any sign-in", async () => {
    onCommand("appearance", () => ({ theme: "light" }));
    onCommand("startup_check", () => {
      throw { code: "profile_in_use" };
    });
    render(App);

    await vi.waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe("light");
    });
    expect(callsTo("appearance")).toHaveLength(1);
  });
});
