// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Account, LoginResult, SecurityNotice } from "./api";
import { setLocale, t } from "./i18n";
import { applyLogin, guarded, handleGatewayEvent, session, signedOut } from "./session.svelte";
import { onCommand, resetCommands } from "../test/tauri";

vi.mock("@tauri-apps/api/core", async () => ({ invoke: (await import("../test/tauri")).invoke }));

beforeEach(() => {
  resetCommands();
  session.screen = "home";
  session.instanceUrl = "http://localhost:8080";
  session.account = {
    userId: "00000000-0000-7000-8000-000000000002",
    deviceId: "00000000-0000-7000-8000-0000000000d1",
    handle: "ann",
    displayName: "Ann",
    isAdmin: false,
    totpEnabled: false,
  };
  session.knownHandles = ["ann", "bob"];
  session.endedMessage = null;
});

/** The engine starts before the shell answers `login`: its events may come first. */
describe("a sign-in answered after the engine's first events", () => {
  const notice = { noticeId: "n1", kind: "password_changed", createdAtMs: 1 } as SecurityNotice;
  const answer = (): LoginResult => ({
    status: "signed_in",
    account: { ...(account as Account) },
    newDevice: false,
    storeReset: false,
  });
  let account: Account | null;

  beforeEach(() => {
    account = session.account;
    signedOut(null);
  });

  it("keeps the connection, the new devices and the notices", async () => {
    handleGatewayEvent({ type: "connected", newDevices: ["d2"], securityNotices: [notice] });
    applyLogin(answer());
    expect(session.screen).toBe("home");
    expect(session.connected).toBe(true);
    expect(session.newDevices).toEqual(["d2"]);
    expect(session.securityNotices).toEqual([notice]);

    // A request that fails while connected: the instance is not lost.
    await guarded(() => Promise.reject({ code: "unreachable" }));
    expect(session.offline).toBe(false);
  });

  it("keeps that the instance went back, told once", () => {
    handleGatewayEvent({ type: "instance_went_back" });
    applyLogin(answer());
    expect(session.instanceWentBack).toBe(true);
    // Forgotten with the session.
    signedOut(null);
    expect(session.instanceWentBack).toBe(false);
  });

  it("starts afresh when nothing came yet", () => {
    // What an earlier session's end left behind.
    handleGatewayEvent({ type: "disconnected" });
    applyLogin(answer());
    expect(session.offline).toBe(false);
    expect(session.connected).toBe(false);
  });
});

describe("a session the instance ended", () => {
  it("says the device was revoked, and forgets it, when a request learns it first", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: "erased", knownHandles: ["bob"] }));
    const result = await guarded(() => Promise.reject({ code: "session_ended" }));

    expect(result.ok).toBe(false);
    expect(session.screen).toBe("auth");
    await vi.waitFor(() => {
      expect(session.endedMessage).toEqual({ key: "ended.revoked" });
    });
    expect(session.knownHandles).toEqual(["bob"]);
  });

  it("says it even when the accounts cannot be listed", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: "failed", knownHandles: null }));
    await guarded(() => Promise.reject({ code: "session_ended" }));
    await vi.waitFor(() => {
      expect(session.endedMessage).toEqual({ key: "ended.revoked_failed" });
    });
    expect(session.knownHandles).toEqual(["ann", "bob"]);
  });

  it("keeps the device, signed out, when it was not revoked", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: null, knownHandles: ["ann", "bob"] }));
    await guarded(() => Promise.reject({ code: "session_ended" }));

    await vi.waitFor(() => {
      expect(session.screen).toBe("auth");
    });
    await Promise.resolve();
    expect(session.endedMessage).toEqual({ key: "ended.invalid" });
    expect(session.knownHandles).toEqual(["ann", "bob"]);
  });

  it("forgets a device the gateway says was revoked", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: null, knownHandles: ["bob"] }));
    handleGatewayEvent({ type: "session_ended", reason: "revoked", deviceRevoked: "erased" });

    expect(session.endedMessage).toEqual({ key: "ended.revoked" });
    await vi.waitFor(() => {
      expect(session.knownHandles).toEqual(["bob"]);
    });
  });
});

describe("a revoked device whose data was not all erased", () => {
  const told = [
    ["noted", "ended.revoked_unfinished"],
    ["failed", "ended.revoked_failed"],
  ] as const;

  for (const [erasure, key] of told) {
    it(`is told as such when a request learns it first (${erasure})`, async () => {
      onCommand("session_ended", () => ({ deviceRevoked: erasure, knownHandles: ["ann", "bob"] }));
      await guarded(() => Promise.reject({ code: "session_ended" }));

      await vi.waitFor(() => {
        expect(session.endedMessage).toEqual({ key });
      });
    });

    it(`is told as such when the gateway tells it (${erasure})`, () => {
      onCommand("session_ended", () => ({ deviceRevoked: null, knownHandles: ["ann", "bob"] }));
      handleGatewayEvent({ type: "session_ended", reason: "revoked", deviceRevoked: erasure });

      expect(session.endedMessage).toEqual({ key });
    });
  }

  it("claims nothing until the request that learnt it first has the answer", async () => {
    let answer: (ended: unknown) => void = () => undefined;
    const first = new Promise((resolve) => (answer = resolve));
    let calls = 0;
    onCommand("session_ended", () => {
      calls += 1;
      return calls === 1 ? first : { deviceRevoked: null, knownHandles: ["bob"] };
    });
    await guarded(() => Promise.reject({ code: "session_ended" }));
    // The shell has given its client to the request: the event knows nothing.
    handleGatewayEvent({ type: "session_ended", reason: "revoked" });
    expect(session.endedMessage).toEqual({ key: "ended.invalid" });

    answer({ deviceRevoked: "noted", knownHandles: ["bob"] });
    await vi.waitFor(() => {
      expect(session.endedMessage).toEqual({ key: "ended.revoked_unfinished" });
    });
    // Nor does an event that comes after the answer take it back.
    handleGatewayEvent({ type: "session_ended", reason: "revoked" });
    expect(session.endedMessage).toEqual({ key: "ended.revoked_unfinished" });
  });

  it("is told in the words agreed, in both languages", () => {
    setLocale("fr");
    const sentence =
      "Les données de cet appareil n'ont pas pu être entièrement effacées de cet ordinateur. Tavern réessaiera au prochain lancement.";
    for (const key of ["ended.revoked_unfinished", "error.device_revoked_unfinished"] as const) {
      expect(t(key)).toContain(sentence);
      expect(t(key)).not.toContain("ont été effacées");
    }
    expect(t("ended.revoked_failed")).not.toContain("ont été effacées");
    expect(t("ended.revoked_failed")).not.toContain("réessaiera");
    setLocale("en");
    for (const key of ["ended.revoked_unfinished", "error.device_revoked_unfinished"] as const) {
      expect(t(key)).toContain("could not be fully erased from this computer. Tavern will try again");
      expect(t(key)).not.toContain("were erased");
    }
  });
});

describe("the offline banner", () => {
  const connected = {
    type: "connected" as const,
    newDevices: [],
    securityNotices: [],
  };

  beforeEach(() => {
    session.offline = false;
    handleGatewayEvent({ type: "disconnected" });
    session.offline = false;
  });

  it("stays off when a request fails while the real-time connection is up", async () => {
    handleGatewayEvent(connected);
    await guarded(() => Promise.reject({ code: "unreachable" }));
    expect(session.offline).toBe(false);
  });

  it("turns on when the instance cannot be reached before any connection, off with one", async () => {
    await guarded(() => Promise.reject({ code: "unreachable" }));
    expect(session.offline).toBe(true);
    handleGatewayEvent(connected);
    expect(session.offline).toBe(false);
  });

  it("follows the connection: on when it drops, off when it is back", () => {
    handleGatewayEvent(connected);
    handleGatewayEvent({ type: "disconnected" });
    expect(session.offline).toBe(true);
    handleGatewayEvent(connected);
    expect(session.offline).toBe(false);
  });
});
