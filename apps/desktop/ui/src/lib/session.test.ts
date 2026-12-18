// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from "vitest";

import { guarded, handleGatewayEvent, session } from "./session.svelte";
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

describe("a session the instance ended", () => {
  it("says the device was revoked, and forgets it, when a request learns it first", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: true, knownHandles: ["bob"] }));
    const result = await guarded(() => Promise.reject({ code: "session_ended" }));

    expect(result.ok).toBe(false);
    expect(session.screen).toBe("auth");
    await vi.waitFor(() => {
      expect(session.endedMessage).toEqual({ key: "ended.revoked" });
    });
    expect(session.knownHandles).toEqual(["bob"]);
  });

  it("keeps the device, signed out, when it was not revoked", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: false, knownHandles: ["ann", "bob"] }));
    await guarded(() => Promise.reject({ code: "session_ended" }));

    await vi.waitFor(() => {
      expect(session.screen).toBe("auth");
    });
    await Promise.resolve();
    expect(session.endedMessage).toEqual({ key: "ended.invalid" });
    expect(session.knownHandles).toEqual(["ann", "bob"]);
  });

  it("forgets a device the gateway says was revoked", async () => {
    onCommand("session_ended", () => ({ deviceRevoked: false, knownHandles: ["bob"] }));
    handleGatewayEvent({ type: "session_ended", reason: "revoked" });

    expect(session.endedMessage).toEqual({ key: "ended.revoked" });
    await vi.waitFor(() => {
      expect(session.knownHandles).toEqual(["bob"]);
    });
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
