// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { setLocale } from "../lib/i18n";
import { session } from "../lib/session.svelte";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Auth from "./Auth.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const ACCOUNT = {
  userId: "00000000-0000-7000-8000-000000000001",
  deviceId: "00000000-0000-7000-8000-0000000000d1",
  handle: "bob",
  displayName: "Bob",
  isAdmin: false,
  totpEnabled: false,
};

beforeEach(() => {
  resetCommands();
  setLocale("en");
  session.screen = "auth";
  session.instanceUrl = "http://localhost:8080";
  session.account = null;
  session.rememberedHandle = "ann";
  session.knownHandles = ["ann", "bob"];
  session.endedMessage = null;
  session.ownKeyPinWrong = null;
  session.signingIn = "";
});

describe("the accounts known on this computer", () => {
  it("are offered, and picking one fills the handle", async () => {
    render(Auth);
    const handle = screen.getByLabelText<HTMLInputElement>("Handle");
    expect(handle.value).toBe("ann");
    expect(screen.getByText(/already a device of this account/)).toBeTruthy();

    await fireEvent.click(screen.getByRole("button", { name: "@bob" }));
    expect(handle.value).toBe("bob");
    expect(document.activeElement).toBe(screen.getByLabelText("Password"));
  });

  it("are not mentioned for another handle", async () => {
    render(Auth);
    const handle = screen.getByLabelText<HTMLInputElement>("Handle");
    await fireEvent.input(handle, { target: { value: "carol" } });

    expect(screen.queryByText(/already a device of this account/)).toBeNull();
  });

  it("include an account signed in for the first time", async () => {
    session.knownHandles = [];
    onCommand("login", () => ({
      status: "signed_in",
      account: ACCOUNT,
      newDevice: true,
      storeReset: false,
      deviceRevoked: false,
    }));
    render(Auth);
    await fireEvent.input(screen.getByLabelText("Handle"), { target: { value: "bob" } });
    await fireEvent.input(screen.getByLabelText("Password"), {
      target: { value: "tournesol-vexant-42-brume" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    await vi.waitFor(() => {
      expect(session.screen).toBe("home");
    });
    expect(callsTo("login")).toHaveLength(1);
    expect(session.knownHandles).toEqual(["bob"]);
    expect(session.showHistoryNotice).toBe(true);
  });
});

describe("a sign-in that the keys of the account stop", () => {
  async function signInFailingWith(code: string): Promise<string> {
    onCommand("login", () => {
      throw { code };
    });
    render(Auth);
    await fireEvent.input(screen.getByLabelText("Password"), {
      target: { value: "tournesol-vexant-42-brume" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    let text = "";
    await vi.waitFor(() => {
      text = screen.getByRole("alert").textContent ?? "";
      expect(text.trim()).not.toBe("");
    });
    expect(session.screen).toBe("auth");
    return text;
  }

  it("says calmly that an account in a retired format is too old", async () => {
    const text = await signInFailingWith("account_too_old");

    expect(text).toContain("created with a version of Tavern that is too old");
    expect(text).toContain("Contact the administrator of the instance");
    expect(text).not.toContain("do not match");
    expect(text).not.toContain("Do not continue");
  });

  it("raises the alarm when the keys do not match the account", async () => {
    const text = await signInFailingWith("untrusted_key_material");

    expect(text).toContain("keys that do not match this account");
    expect(text).toContain("Do not continue");
    expect(text).not.toContain("too old");
  });

  it("never says that a revoked device was erased while a part of it stays", async () => {
    const text = await signInFailingWith("device_revoked_unfinished");

    expect(text).toContain("could not be fully erased from this computer");
    expect(text).not.toContain("were erased");
    // It cannot be used any more: no longer offered as this computer's.
    expect(session.knownHandles).toEqual(["bob"]);
  });
});

describe("a device the instance no longer knows", () => {
  it("is forgotten from the list, says why, and the next sign-in enrols a new device", async () => {
    let refused = true;
    onCommand("login", () => {
      if (refused) {
        refused = false;
        throw { code: "device_revoked" };
      }
      return {
        status: "signed_in",
        account: { ...ACCOUNT, handle: "ann" },
        newDevice: true,
        storeReset: false,
        deviceRevoked: false,
      };
    });
    render(Auth);
    await fireEvent.input(screen.getByLabelText("Password"), {
      target: { value: "tournesol-vexant-42-brume" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("revoked from another device");
    expect(alert.textContent).toContain("erased from this computer");
    // The core forgot the device: the account is no longer offered as one.
    expect(session.knownHandles).toEqual(["bob"]);
    expect(screen.queryByRole("button", { name: "@ann" })).toBeNull();
    expect(screen.queryByText(/already a device of this account/)).toBeNull();

    await fireEvent.input(screen.getByLabelText("Password"), {
      target: { value: "tournesol-vexant-42-brume" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await vi.waitFor(() => {
      expect(session.screen).toBe("home");
    });
    expect(callsTo("login")).toHaveLength(2);
    expect(session.knownHandles).toEqual(["bob", "ann"]);
  });
});

describe("a device that pinned another key for its own account", () => {
  async function signInStranded(): Promise<HTMLElement> {
    onCommand("login", () => {
      throw { code: "own_key_pin_wrong" };
    });
    render(Auth);
    await fireEvent.input(screen.getByLabelText("Password"), {
      target: { value: "tournesol-vexant-42-brume" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    return await screen.findByText(/The only way out is to erase this device/);
  }

  it("is told the one way out, not that the instance's keys are forged", async () => {
    const text = await signInStranded();

    expect(text.textContent).not.toContain("contact the administrator");
    expect(session.ownKeyPinWrong).toBe("ann");
    expect(screen.getByRole("button", { name: "Erase this device" })).toBeTruthy();
  });

  it("erases the device, confirmed first, and forgets the account", async () => {
    onCommand("erase_device", () => ({ erasure: "erased", knownHandles: ["bob"] }));
    await signInStranded();
    await fireEvent.click(screen.getByRole("button", { name: "Erase this device" }));
    const dialog = screen.getByRole("alertdialog");
    expect(callsTo("erase_device")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    await vi.waitFor(() => {
      expect(callsTo("erase_device")).toHaveLength(1);
    });
    expect(session.endedMessage).toEqual({ key: "ended.erased", params: { handle: "ann" } });
    expect(session.knownHandles).toEqual(["bob"]);
    expect(session.ownKeyPinWrong).toBeNull();
    expect(screen.queryByText(/The only way out is to erase this device/)).toBeNull();
  });

  it("says that a part of the data stays, and that it is to be tried again", async () => {
    onCommand("erase_device", () => ({ erasure: "failed", knownHandles: ["ann", "bob"] }));
    await signInStranded();
    await fireEvent.click(screen.getByRole("button", { name: "Erase this device" }));
    const dialog = screen.getByRole("alertdialog");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    expect(
      await screen.findByText(
        "This device was revoked, but its data could not be fully erased from this computer. Restart Tavern to try again, especially before giving this computer away.",
      ),
    ).toBeTruthy();
    expect(session.ownKeyPinWrong).toBeNull();
    expect(session.knownHandles).toEqual(["ann", "bob"]);
  });

  it("keeps the way out, with the error, when the erasure fails", async () => {
    onCommand("erase_device", () => {
      throw { code: "unreachable" };
    });
    await signInStranded();
    await fireEvent.click(screen.getByRole("button", { name: "Erase this device" }));
    const dialog = screen.getByRole("alertdialog");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
    expect(session.ownKeyPinWrong).toBe("ann");
    expect(screen.getByRole("button", { name: "Erase this device" })).toBeTruthy();
  });
});

describe("the reason for being back here", () => {
  it("names the account whose device was erased", () => {
    session.endedMessage = { key: "ended.erased", params: { handle: "ann" } };
    render(Auth);

    const notice = screen.getByText(/was erased from this device/);
    expect(notice.textContent).toContain("@\u2068ann\u2069");
  });
});
