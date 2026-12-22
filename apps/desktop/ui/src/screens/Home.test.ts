// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { SecurityNotice } from "../lib/api";
import { setLocale } from "../lib/i18n";
import { nav } from "../lib/nav.svelte";
import { info } from "../test/conversations";
import { handleGatewayEvent, session } from "../lib/session.svelte";
import { callsTo, onCommand, resetCommands } from "../test/tauri";
import Home from "./Home.svelte";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

const notice: SecurityNotice = {
  noticeId: "00000000-0000-7000-8000-0000000000f1",
  kind: "totp_disabled_by_admin",
  createdAtMs: 1_800_000_000_000,
};

beforeEach(() => {
  resetCommands();
  setLocale("en");
  session.screen = "home";
  session.instanceUrl = "http://localhost:8080";
  session.account = {
    userId: "00000000-0000-7000-8000-000000000002",
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "uma",
    displayName: "Uma",
    isAdmin: false,
    totpEnabled: true,
  };
  session.newDevices = [];
  session.securityNotices = [];
  nav.view = "conversations";
  nav.conversation = null;
  nav.trust = null;
  session.instanceWentBack = false;
  session.offline = false;
  session.connected = false;
  session.clockSkew = false;
  session.accountAlarm = false;
  session.storeResetAtMs = null;
  session.endedMessage = null;
  onCommand("devices", () => []);
  onCommand("session_ended", () => ({ deviceRevoked: null, knownHandles: [] }));
  onCommand("friends", () => ({ friends: [], received: [], sent: [], blocked: [] }));
  onCommand("account_alarms", () => []);
  onCommand("store_reset", () => null);
});

describe("the top of the window", () => {
  it("has no band when there is no banner", () => {
    const { container } = render(Home);
    expect(container.querySelector(".banners")).toBeNull();
    expect(container.querySelector(".window")?.firstElementChild?.className).toContain("columns");
  });

  it("shows the banners above the columns", () => {
    session.offline = true;
    const { container } = render(Home);
    expect(container.querySelector(".window")?.firstElementChild?.className).toContain("banners");
  });
});

describe("the new devices", () => {
  it("open the devices tab of the settings", async () => {
    nav.view = "conversations";
    nav.settingsTab = "appearance";
    session.newDevices = ["00000000-0000-7000-8000-0000000000d2"];
    // jsdom has no scrolling; the three webviews have `scrollIntoView`.
    const scrolled: string[] = [];
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this.id);
    };
    render(Home);
    await fireEvent.click(screen.getByRole("button", { name: "Review my devices" }));

    expect(nav.view).toBe("settings");
    expect(screen.getByRole("tab", { name: "Devices" }).getAttribute("aria-selected")).toBe("true");
    await vi.waitFor(() => {
      expect(scrolled).toEqual(["devices-title"]);
    });
  });
});

describe("the conversations", () => {
  it("count their unread messages on the Conversations entry", async () => {
    onCommand("conversations", () => [
      { conversation: info(), last: null, unread: 2 },
      { conversation: info({ conversationId: "c2" }), last: null, unread: 3 },
    ]);
    render(Home);

    expect(
      await screen.findByRole("button", { name: /^Conversations\s*, unread: 5$/ }),
    ).toBeTruthy();
  });
});

describe("the friend list", () => {
  it("counts the requests received on the Friends entry", async () => {
    onCommand("friends", () => ({
      friends: [],
      received: [
        { userId: "00000000-0000-7000-8000-000000000003", handle: "ines", displayName: "Inès", sinceMs: 0 },
      ],
      sent: [],
      blocked: [],
    }));
    render(Home);

    expect(await screen.findByRole("button", { name: /^Friends\s*, requests received: 1$/ })).toBeTruthy();
  });

  it("is read again on each connection and reload", async () => {
    render(Home);
    await vi.waitFor(() => {
      expect(callsTo("friends")).toHaveLength(1);
    });
    handleGatewayEvent({ type: "connected", newDevices: [], securityNotices: [] });
    await vi.waitFor(() => {
      expect(callsTo("friends")).toHaveLength(2);
    });
    onCommand("account", () => session.account);
    handleGatewayEvent({ type: "reload" });
    await vi.waitFor(() => {
      expect(callsTo("friends")).toHaveLength(3);
    });
  });
});

describe("a reload", () => {
  it("reads the account again", async () => {
    onCommand("account", () => ({ ...session.account, totpEnabled: false }));
    render(Home);
    handleGatewayEvent({ type: "reload" });

    await vi.waitFor(() => {
      expect(session.account?.totpEnabled).toBe(false);
    });
    expect(callsTo("account")).toHaveLength(1);
  });
});

describe("an instance gone back", () => {
  it("shows that the sync stopped, in place of the connection's state", async () => {
    render(Home);
    handleGatewayEvent({ type: "disconnected" });
    handleGatewayEvent({ type: "instance_went_back" });

    expect(await screen.findByText(/went back to an earlier backup/)).toBeTruthy();
    expect(screen.queryByText(/Connection lost/)).toBeNull();
  });

  it("offers to erase this device, after a confirmation", async () => {
    onCommand("erase_device", () => ({ erasure: "noted", knownHandles: ["ann"] }));
    session.instanceWentBack = true;
    render(Home);
    await fireEvent.click(screen.getByRole("button", { name: "Erase this device" }));
    const dialog = screen.getByRole("alertdialog");
    expect(callsTo("erase_device")).toEqual([]);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Erase this device" }));

    expect(callsTo("erase_device")).toHaveLength(1);
    await vi.waitFor(() => {
      expect(session.account).toBeNull();
    });
    expect(session.endedMessage?.key).toBe("ended.erased_unfinished");
  });

  it("says why the device could not be erased", async () => {
    onCommand("erase_device", () => {
      throw { code: "unreachable" };
    });
    session.instanceWentBack = true;
    render(Home);
    await fireEvent.click(screen.getByRole("button", { name: "Erase this device" }));
    await fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", { name: "Erase this device" }),
    );
    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
    expect(session.account).not.toBeNull();
  });
});

describe("security notices", () => {
  it("are shown when pushed, and update what the notice changed", () => {
    render(Home);
    handleGatewayEvent({ type: "security_notice", notice });
    handleGatewayEvent({ type: "security_notice", notice });

    expect(session.securityNotices).toEqual([notice]);
    expect(session.account?.totpEnabled).toBe(false);
  });

  it("are replayed on connection and stay until acknowledged", async () => {
    onCommand("ack_security_notices", () => undefined);
    render(Home);
    handleGatewayEvent({ type: "connected", newDevices: [], securityNotices: [notice] });

    expect(await screen.findByText(/An administrator disabled two-factor/)).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "OK, noted" }));

    expect(callsTo("ack_security_notices")).toEqual([{ noticeIds: [notice.noticeId] }]);
    await vi.waitFor(() => {
      expect(screen.queryByText(/An administrator disabled two-factor/)).toBeNull();
    });
  });

  it("stay on screen, with an error, when the acknowledgement fails", async () => {
    onCommand("ack_security_notices", () => {
      throw { code: "unreachable" };
    });
    render(Home);
    handleGatewayEvent({ type: "connected", newDevices: [], securityNotices: [notice] });
    await fireEvent.click(await screen.findByRole("button", { name: "OK, noted" }));

    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
    expect(session.securityNotices).toEqual([notice]);
  });

  it("have a message for every kind", () => {
    const kinds: SecurityNotice["kind"][] = [
      "totp_disabled_by_admin",
      "password_changed",
      "account_recovered",
      "device_revoked",
      "recovery_key_replaced",
      "instance_restored",
      "instance_restored_admin",
      "other",
    ];
    render(Home);
    handleGatewayEvent({
      type: "connected",
      newDevices: [],
      securityNotices: kinds.map((kind, index) => ({ ...notice, kind, noticeId: `n${index}` })),
    });
    expect(session.securityNotices).toHaveLength(kinds.length);
  });
});

describe("the notice of a restored backup", () => {
  it("gives the date of the backup and what to do again", async () => {
    render(Home);
    handleGatewayEvent({
      type: "connected",
      newDevices: [],
      securityNotices: [
        { ...notice, kind: "instance_restored", backupTakenAtMs: Date.UTC(2026, 10, 2, 12) },
      ],
    });
    const text = (await screen.findByText(/restored from a backup of/)).textContent ?? "";
    expect(text).toContain("2026");
    expect(text).toContain("change your password and create a new recovery key");
    expect(text).toContain("revoke again");
  });

  it("tells an administrator what the restore undid of their actions", async () => {
    render(Home);
    handleGatewayEvent({
      type: "connected",
      newDevices: [],
      securityNotices: [
        {
          ...notice,
          kind: "instance_restored_admin",
          backupTakenAtMs: Date.UTC(2026, 10, 2, 12),
        },
      ],
    });
    const text = (await screen.findByText(/As an administrator/)).textContent ?? "";
    expect(text).toContain("2026");
    expect(text).toContain("Accounts disabled since are active again");
    expect(text).toContain("invitation");
  });

  it("says so when the date of the backup is unknown", async () => {
    render(Home);
    handleGatewayEvent({
      type: "connected",
      newDevices: [],
      securityNotices: [{ ...notice, kind: "instance_restored" }],
    });
    expect(
      await screen.findByText(/restored from a backup: everything done on it after the backup/),
    ).toBeTruthy();
  });
});

describe("acknowledging new devices", () => {
  it("keeps the warning, with an error, when the instance was not told", async () => {
    onCommand("ack_new_devices", () => {
      throw { code: "unreachable" };
    });
    session.newDevices = ["00000000-0000-7000-8000-0000000000d2"];
    render(Home);
    await fireEvent.click(screen.getByRole("button", { name: "It was me" }));

    expect(await screen.findByText(/The instance cannot be reached/)).toBeTruthy();
    expect(session.newDevices).toHaveLength(1);
  });
});

describe("a store reset", () => {
  it("is shown until acknowledged, then read again", async () => {
    let reset: number | null = 1_700_000_000_000;
    onCommand("store_reset", () => reset);
    onCommand("acknowledge_store_reset", () => {
      reset = null;
    });
    render(Home);

    expect(await screen.findByText("Local data reset")).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "Understood" }));
    expect(callsTo("acknowledge_store_reset")).toHaveLength(1);
    await vi.waitFor(() => {
      expect(screen.queryByText("Local data reset")).toBeNull();
    });
  });

  it("stays when the acknowledgement fails, with why", async () => {
    onCommand("store_reset", () => 1_700_000_000_000);
    onCommand("acknowledge_store_reset", () => {
      throw { code: "local_store_unavailable" };
    });
    render(Home);
    await fireEvent.click(await screen.findByRole("button", { name: "Understood" }));
    expect(await screen.findByText(/data on this computer cannot be opened/)).toBeTruthy();
    expect(screen.getByText("Local data reset")).toBeTruthy();
  });
});

describe("the account's alarm", () => {
  it("is shown while an alarm is open", async () => {
    onCommand("account_alarms", () => [
      { kind: "own_identity_changed", userId: null, deviceId: null, atMs: 1, lifted: false },
    ]);
    render(Home);
    expect(await screen.findByText("Account alarm")).toBeTruthy();
    expect(screen.getByText("Account alarm").closest("section")?.getAttribute("role")).toBe("alert");
    await fireEvent.click(screen.getByRole("button", { name: "View" }));
    expect(nav.view).toBe("settings");
    expect(nav.settingsTab).toBe("account");
  });

  it("is not shown once lifted", async () => {
    onCommand("account_alarms", () => [
      { kind: "own_identity_changed", userId: null, deviceId: null, atMs: 1, lifted: true },
    ]);
    render(Home);
    await vi.waitFor(() => {
      expect(callsTo("account_alarms")).toHaveLength(1);
    });
    expect(screen.queryByText("Account alarm")).toBeNull();
  });
});

describe("the clock", () => {
  it("is shown off until the next connection", async () => {
    session.clockSkew = true;
    render(Home);
    expect(screen.getByText("This computer's clock is off")).toBeTruthy();
  });
});

describe("the connection's state", () => {
  it("is lost when a command cannot reach the instance, until the next connection", async () => {
    let reachable = false;
    onCommand("friends", () => {
      if (!reachable) {
        throw { code: "unreachable" };
      }
      return { friends: [], received: [], sent: [], blocked: [] };
    });
    render(Home);
    expect(await screen.findByText("Connection lost")).toBeTruthy();
    reachable = true;

    session.clockSkew = true;
    handleGatewayEvent({ type: "connected", newDevices: [], securityNotices: [] });
    await vi.waitFor(() => {
      expect(screen.queryByText("Connection lost")).toBeNull();
    });
    expect(session.clockSkew).toBe(false);
  });
});
