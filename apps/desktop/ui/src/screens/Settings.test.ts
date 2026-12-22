// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Device } from "../lib/api";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { handleGatewayEvent, session } from "../lib/session.svelte";
import { appearance, resetThemeForTests } from "../lib/theme.svelte";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Settings from "./Settings.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const here: Device = {
  deviceId: "00000000-0000-7000-8000-0000000000d1",
  platform: "macos",
  createdAtMs: 0,
  lastSeenAtMs: null,
  current: true,
};
const other: Device = { ...here, deviceId: "00000000-0000-7000-8000-0000000000d2", current: false };

beforeEach(() => {
  resetCommands();
  resetThemeForTests();
  setLocale("en");
  appearance.theme = "system";
  delete document.documentElement.dataset.theme;
  session.screen = "home";
  session.instanceUrl = "https://chat.example.org";
  session.account = {
    userId: "00000000-0000-7000-8000-000000000001",
    deviceId: here.deviceId,
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: true,
  };
  session.knownHandles = ["ann", "bob"];
  session.rememberedHandle = "ann";
  session.endedMessage = null;
  session.newDevices = [];
  onCommand("devices", () => [here, other]);
  onCommand("account_alarms", () => []);
  session.accountAlarm = false;
});

describe("the tabs", () => {
  it("are account, devices and appearance, administration for an administrator only", async () => {
    nav.settingsTab = "account";
    const { unmount } = render(Settings);
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent?.trim())).toEqual([
      "Account",
      "Devices",
      "Appearance",
    ]);
    unmount();
    session.account = { ...session.account!, isAdmin: true };
    onCommand("admin_invites", () => []);
    onCommand("admin_users", () => []);
    render(Settings);
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent?.trim())).toEqual([
      "Account",
      "Devices",
      "Appearance",
      "Administration",
    ]);
  });

  it("move with the arrow keys, each showing its sections", async () => {
    nav.settingsTab = "account";
    render(Settings);
    expect(screen.getByRole("tabpanel").textContent).toContain("Two-factor authentication");
    const account = screen.getByRole("tab", { name: "Account" });
    account.focus();
    await fireEvent.keyDown(account, { key: "ArrowRight" });

    const devices = screen.getByRole("tab", { name: "Devices" });
    expect(devices.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(devices);
    expect(screen.getByRole("button", { name: "Sign out and erase this device" })).toBeTruthy();
    await fireEvent.keyDown(devices, { key: "End" });
    expect(screen.getByRole("radio", { name: "Dark" })).toBeTruthy();
    await fireEvent.keyDown(screen.getByRole("tab", { name: "Appearance" }), { key: "Home" });
    expect(nav.settingsTab).toBe("account");
  });

  it("fall back to the account when the tab is another account's administration", () => {
    nav.settingsTab = "admin";
    render(Settings);
    expect(nav.settingsTab).toBe("account");
    expect(screen.getByRole("tab", { name: "Account" }).getAttribute("aria-selected")).toBe("true");
  });
});

describe("the theme", () => {
  beforeEach(() => {
    nav.settingsTab = "appearance";
  });

  it("is kept by the profile, then shown", async () => {
    onCommand("set_appearance", () => undefined);
    render(Settings);
    await fireEvent.click(screen.getByRole("radio", { name: "Dark" }));

    await vi.waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe("dark");
    });
    expect(callsTo("set_appearance")).toEqual([{ appearance: { theme: "dark" } }]);
    expect(appearance.theme).toBe("dark");
    expect((screen.getByRole("radio", { name: "Dark" }) as HTMLInputElement).checked).toBe(true);
  });

  it("stays as it was, with an error, when it cannot be kept", async () => {
    onCommand("set_appearance", () => {
      throw { code: "settings_unavailable" };
    });
    render(Settings);
    await fireEvent.click(screen.getByRole("radio", { name: "Light" }));

    expect(await screen.findByText(/could not be saved on this computer/)).toBeTruthy();
    expect(appearance.theme).toBe("system");
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });
});

describe("the account", () => {
  beforeEach(() => {
    nav.settingsTab = "account";
  });

  it("shows the handle, the instance and the second factor", () => {
    render(Settings);
    expect(screen.getByText("@ann")).toBeTruthy();
    expect(screen.getByText("chat.example.org")).toBeTruthy();
    expect(screen.getByRole("button", { name: "On" })).toBeTruthy();
  });
});

describe("signing out", () => {
  beforeEach(() => {
    nav.settingsTab = "devices";
  });

  it("says so when the instance could not be told", async () => {
    onCommand("logout", () => {
      throw { code: "unreachable" };
    });
    render(Settings);
    await fireEvent.click(screen.getByRole("button", { name: "Sign out" }));

    await vi.waitFor(() => {
      expect(session.screen).toBe("auth");
    });
    expect(session.endedMessage).toEqual({ key: "ended.logout_unconfirmed" });
  });
});

describe("erasing this device", () => {
  beforeEach(() => {
    nav.settingsTab = "devices";
  });

  async function askToErase(): Promise<HTMLElement> {
    render(Settings);
    await fireEvent.click(
      await screen.findByRole("button", { name: "Sign out and erase this device" }),
    );
    return screen.getByRole("alertdialog");
  }

  it("is offered on this device only, and asks first", async () => {
    const dialog = await askToErase();

    expect(screen.getAllByRole("button", { name: "Sign out and erase this device" })).toHaveLength(1);
    expect(dialog.textContent).toContain("cannot be undone");
    expect(callsTo("erase_device")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(callsTo("erase_device")).toEqual([]);
  });

  it("signs out and forgets the account on this computer", async () => {
    onCommand("erase_device", () => ({ erasure: "erased", knownHandles: ["bob"] }));
    const dialog = await askToErase();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    await vi.waitFor(() => {
      expect(session.screen).toBe("auth");
    });
    expect(callsTo("erase_device")).toHaveLength(1);
    expect(session.endedMessage).toEqual({ key: "ended.erased", params: { handle: "ann" } });
    expect(session.account).toBeNull();
    expect(session.knownHandles).toEqual(["bob"]);
    expect(session.rememberedHandle).toBeNull();
  });

  it("forgets the account even when the revocation notice arrives first", async () => {
    // The instance tells the device it is revoked before it answers the
    // request that revoked it: the window is signed out by then.
    onCommand("session_ended", () => ({ deviceRevoked: "erased", knownHandles: ["bob"] }));
    onCommand("erase_device", () => {
      handleGatewayEvent({ type: "session_ended", reason: "revoked" });
      return { erasure: "erased", knownHandles: ["bob"] };
    });
    const dialog = await askToErase();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    await vi.waitFor(() => {
      expect(session.endedMessage?.key).toBe("ended.erased");
    });
    expect(session.endedMessage?.params).toEqual({ handle: "ann" });
    expect(session.screen).toBe("auth");
    expect(session.knownHandles).toEqual(["bob"]);
    expect(session.rememberedHandle).toBeNull();
  });

  for (const erasure of ["noted", "failed"]) {
    it(`never says that all is erased when a part stays (${erasure})`, async () => {
      onCommand("session_ended", () => ({ deviceRevoked: null, knownHandles: null }));
      onCommand("erase_device", () => ({ erasure, knownHandles: ["ann", "bob"] }));
      const dialog = await askToErase();
      await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

      // Revoked: signed out, never as if it could go on.
      await vi.waitFor(() => {
        expect(session.screen).toBe("auth");
      });
      expect(session.account).toBeNull();
      expect(session.endedMessage?.key).toBe("ended.erased_unfinished");
      expect(session.knownHandles).toEqual(["ann", "bob"]);
      // The instance's own notice, late, takes nothing back.
      handleGatewayEvent({ type: "session_ended", reason: "revoked" });
      expect(session.endedMessage?.key).toBe("ended.erased_unfinished");
    });
  }

  it("says it too when the accounts cannot be listed", async () => {
    onCommand("erase_device", () => ({ erasure: "erased", knownHandles: null }));
    const dialog = await askToErase();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));
    await vi.waitFor(() => {
      expect(session.endedMessage?.key).toBe("ended.erased");
    });
    expect(session.knownHandles).toEqual(["bob"]);
  });

  it("keeps the user signed in, with the error, when the instance refuses", async () => {
    onCommand("erase_device", () => {
      throw { code: "unreachable" };
    });
    const dialog = await askToErase();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
    expect(session.screen).toBe("home");
    expect(session.knownHandles).toEqual(["ann", "bob"]);
  });
});

describe("the account's alarm", () => {
  const alarm = {
    kind: "own_identity_changed",
    userId: null,
    deviceId: null,
    atMs: Date.UTC(2026, 11, 14, 21, 41),
    lifted: false,
  };

  beforeEach(() => {
    nav.settingsTab = "account";
    session.accountAlarm = true;
  });

  it("is lifted when the instance serves the pinned key again, read again after", async () => {
    let alarms = [alarm];
    onCommand("account_alarms", () => alarms);
    onCommand("lift_account_alarm", () => {
      alarms = [{ ...alarm, lifted: true }];
    });
    render(Settings);
    const card = (await screen.findByRole("heading", { name: "Account alarm" })).closest("section");
    expect(card?.textContent).toMatch(/2026.*another key for your own account/);
    await fireEvent.click(screen.getByRole("button", { name: "Read the key again and lift" }));

    expect(callsTo("lift_account_alarm")).toHaveLength(1);
    expect(await screen.findByText(/serves the pinned key again: alarm lifted/)).toBeTruthy();
    expect(session.accountAlarm).toBe(false);
    expect(screen.queryByRole("heading", { name: "Account alarm" })).toBeNull();
  });

  it("stays while the instance serves another key, with why", async () => {
    onCommand("account_alarms", () => [alarm]);
    onCommand("lift_account_alarm", () => {
      throw { code: "trust_refused", detail: "key_served_differently" };
    });
    render(Settings);
    await fireEvent.click(await screen.findByRole("button", { name: "Read the key again and lift" }));
    expect(await screen.findByText(/still serves another key: the alarm stays open/)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Account alarm" })).toBeTruthy();
  });

  it("says when the instance cannot be reached to read the key", async () => {
    onCommand("account_alarms", () => [alarm]);
    onCommand("lift_account_alarm", () => {
      throw { code: "trust_refused", detail: "instance_unreachable" };
    });
    render(Settings);
    await fireEvent.click(await screen.findByRole("button", { name: "Read the key again and lift" }));
    expect(await screen.findByText(/its key cannot be read again/)).toBeTruthy();
  });
});
