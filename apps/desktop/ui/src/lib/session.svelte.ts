// SPDX-License-Identifier: AGPL-3.0-or-later

// Interface state. It holds only what is displayed: no key, no token.
// A password is kept here for the few seconds between "create my account"
// and the first sign-in that follows the recovery key screen, then erased.

import {
  api,
  toCommandError,
  type CommandError,
  type DeviceErasure,
  type ErasedDevice,
  type Account,
  type GatewayEvent,
  type LoginResult,
  type SecurityNotice,
} from "./api";
import type { MessageKey } from "./i18n";

export type Screen = "starting" | "locked" | "instance" | "auth" | "recovery" | "totp" | "home";

/** Why the user is back on the sign-in screen. */
export interface EndedMessage {
  key: MessageKey;
  params?: Record<string, string>;
}

interface PendingRegistration {
  handle: string;
  password: string;
  recoveryKey: string;
  isAdmin: boolean;
}

export const session = $state({
  /** "starting" until the window knows it holds its profile. */
  screen: "starting" as Screen,
  /** Why the window cannot be used ("locked"): another window holds the profile. */
  startupError: null as CommandError | null,
  instanceUrl: "",
  rememberedHandle: null as string | null,
  /** Accounts that have a device on this computer for this instance. */
  knownHandles: [] as string[],
  /** The instance is older than this client. */
  serverOutdated: false,
  account: null as Account | null,
  /** Set between registration and the first sign-in. */
  registration: null as PendingRegistration | null,
  /** This sign-in enrolled the device: explain the missing history. */
  showHistoryNotice: false,
  /** The local store of this device could not be opened and starts empty. */
  /** Devices added to the account that the user has not acknowledged. */
  newDevices: [] as string[],
  /** The instance cannot be reached: the banner says so. */
  offline: false,
  /**
   * The real-time connection is up, as its events tell. A request that
   * fails while it is up never turns the banner on: it is not lost.
   */
  connected: false,
  /**
   * The instance went back to an earlier backup than this device saw: its
   * sync stopped, until the device is reset and enrolled again.
   */
  instanceWentBack: false,
  /** Security notices of the account that this device has not acknowledged. */
  securityNotices: [] as SecurityNotice[],
  /** Why the user is back on the sign-in screen, if the session ended. */
  endedMessage: null as EndedMessage | null,
  /** The handle of the sign-in under way, for the screens that follow it. */
  signingIn: "",
  /**
   * The account whose device pinned another key for it than its own
   * (`own_key_pin_wrong`): the one way out is to erase this device.
   */
  ownKeyPinWrong: null as string | null,
  /**
   * Counts the times what is shown must be read again: each connection
   * (the instance may have changed anything meanwhile) and each `reload`.
   */
  reloads: 0,
  /** This computer's clock is off from the instance's: until the next connection. */
  clockSkew: false,
  /** The instance serves another key for this account than the one pinned. */
  accountAlarm: false,
  /** When this device's store was reset, if the user has not acknowledged it. */
  storeResetAtMs: null as number | null,
});

/** Applies the result of `login` or `submit_totp`. */
export function applyLogin(result: LoginResult): void {
  if (result.status === "totp_required") {
    session.screen = "totp";
    return;
  }
  session.account = result.account;
  session.showHistoryNotice = result.newDevice;
  if (!session.knownHandles.includes(result.account.handle)) {
    session.knownHandles.push(result.account.handle);
  }
  session.registration = null;
  session.endedMessage = null;
  session.ownKeyPinWrong = null;
  // The engine starts before the shell answers: what it told already stays
  // (`signedOut` cleared the rest). Not connected yet, nothing came but what
  // an earlier session's end may have left.
  if (!session.connected) {
    session.newDevices = [];
    session.securityNotices = [];
    session.offline = false;
  }
  session.screen = "home";
}

/** Returns to the sign-in screen, forgetting everything about the account. */
export function signedOut(reason: MessageKey | null, params?: Record<string, string>): void {
  if (session.account !== null) {
    session.rememberedHandle = session.account.handle;
  }
  session.account = null;
  session.registration = null;
  session.newDevices = [];
  session.showHistoryNotice = false;
  session.clockSkew = false;
  session.accountAlarm = false;
  session.storeResetAtMs = null;
  session.securityNotices = [];
  session.offline = false;
  session.connected = false;
  session.instanceWentBack = false;
  session.endedMessage =
    reason === null ? null : params === undefined ? { key: reason } : { key: reason, params };
  session.screen = session.instanceUrl === "" ? "instance" : "auth";
}

function addNewDevices(ids: readonly string[]): void {
  const own = session.account?.deviceId;
  for (const id of ids) {
    if (id !== own && !session.newDevices.includes(id)) {
      session.newDevices.push(id);
    }
  }
}

/**
 * Returns to the sign-in screen after the device of `handle` was revoked at
 * the user's request: its data is said to be erased only when it is. The
 * accounts still known on this computer come from the keychain: the
 * instance's revocation notice may have signed the window out already, so
 * its own state no longer says which account was erased.
 */
export function erased(handle: string, { erasure, knownHandles }: ErasedDevice): void {
  if (erasure === "erased") {
    signedOut("ended.erased", { handle });
  } else {
    signedOut("ended.erased_unfinished");
  }
  session.knownHandles =
    knownHandles ??
    session.knownHandles.filter((known) => erasure !== "erased" || known !== handle);
  if (session.rememberedHandle === handle) {
    session.rememberedHandle = null;
  }
}

/** What is said of a revoked device: erased only when it is. */
export const REVOKED: Record<DeviceErasure, MessageKey> = {
  erased: "ended.revoked",
  noted: "ended.revoked_unfinished",
  failed: "ended.revoked_failed",
};

/**
 * Once signed out after the instance ended the session: the shell asks why
 * and, for a revoked device, erases it. The accounts of this computer are
 * read again, and the message names the revocation once it is known.
 */
function forgetEndedSession(): void {
  void api
    .sessionEnded()
    .then((ended) => {
      if (ended.knownHandles !== null) {
        session.knownHandles = ended.knownHandles;
      }
      if (ended.deviceRevoked !== null && session.endedMessage?.key === "ended.invalid") {
        session.endedMessage = { key: REVOKED[ended.deviceRevoked] };
      }
    })
    .catch(() => undefined);
}

/**
 * The gateway says this device was revoked. Without `erasure`, a request
 * learnt it first and has the device erased: what it tells is kept, or
 * awaited (`forgetEndedSession`), and nothing is claimed meanwhile.
 */
function deviceRevoked(erasure: DeviceErasure | undefined): void {
  const told = session.account === null ? session.endedMessage : null;
  signedOut(erasure === undefined ? "ended.invalid" : REVOKED[erasure]);
  if (erasure === undefined && told !== null) {
    session.endedMessage = told;
  }
}

/** Reacts to a notification from the gateway. */
export function handleGatewayEvent(event: GatewayEvent): void {
  switch (event.type) {
    case "connected":
      session.connected = true;
      session.offline = false;
      // Told again by the next `ClockSkew` if it still holds.
      session.clockSkew = false;
      session.reloads += 1;
      addNewDevices(event.newDevices);
      // The instance lists everything this device has not acknowledged.
      session.securityNotices = event.securityNotices;
      break;
    case "device_added":
      addNewDevices([event.deviceId]);
      break;
    case "device_removed":
      session.newDevices = session.newDevices.filter((id) => id !== event.deviceId);
      break;
    case "security_notice":
      if (!session.securityNotices.some((known) => known.noticeId === event.notice.noticeId)) {
        session.securityNotices.push(event.notice);
      }
      if (event.notice.kind === "totp_disabled_by_admin" && session.account !== null) {
        session.account.totpEnabled = false;
      }
      break;
    case "disconnected":
      session.connected = false;
      session.offline = true;
      break;
    case "instance_went_back":
      session.instanceWentBack = true;
      break;
    case "session_ended":
      if (event.reason === "revoked") {
        deviceRevoked(event.deviceRevoked);
      } else {
        signedOut(`ended.${event.reason}`);
      }
      forgetEndedSession();
      break;
    case "reload":
      session.reloads += 1;
      // Events were dropped: the account is read again now (a dropped
      // notice may have changed it); the devices and notices come again
      // with the next `connected`, which the instance replays.
      void api
        .account()
        .then((account) => {
          if (session.account !== null) {
            session.account = account;
          }
        })
        .catch(() => undefined);
      break;
  }
}

/**
 * Runs a command of the signed-in area. A session that ended on the instance
 * sends the user back to the sign-in screen; other errors are returned.
 */
export async function guarded<T>(
  action: () => Promise<T>,
): Promise<{ ok: true; value: T } | { ok: false; error: ReturnType<typeof toCommandError> }> {
  try {
    return { ok: true, value: await action() };
  } catch (thrown: unknown) {
    const error = toCommandError(thrown);
    if (error.code === "unreachable" && session.account !== null && !session.connected) {
      // Before any connection (the gateway only tells a connection lost):
      // until the next connection says otherwise.
      session.offline = true;
    }
    if (error.code === "session_ended" || error.code === "not_signed_in") {
      signedOut("ended.invalid");
      forgetEndedSession();
    }
    return { ok: false, error };
  }
}

/**
 * The first thing the window does: whether it holds its profile. Another
 * window on the same profile shows the error at once, and nothing else.
 */
export async function startUp(): Promise<void> {
  try {
    await api.startupCheck();
    session.screen = "instance";
  } catch (thrown: unknown) {
    session.startupError = toCommandError(thrown);
    session.screen = "locked";
  }
}
