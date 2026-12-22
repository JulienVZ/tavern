// SPDX-License-Identifier: AGPL-3.0-or-later

// What the window shows of this device, read from its store (task 12):
// the alarm of the account and a store reset not acknowledged. Read on
// arrival, on each connection and `reload`, and when the shell says the
// account's alarm changed.

import { api, type CommandError } from "./api";
import { erased, guarded, session } from "./session.svelte";

/** Reads the account's alarm again: open when one is not lifted. */
export async function refreshAccountAlarm(): Promise<void> {
  const result = await guarded(() => api.accountAlarms());
  if (result.ok) {
    session.accountAlarm = result.value.some((alarm) => !alarm.lifted);
  }
}

/** Reads again whether a store reset waits for its acknowledgement. */
export async function refreshStoreReset(): Promise<void> {
  const result = await guarded(() => api.storeReset());
  if (result.ok) {
    session.storeResetAtMs = result.value;
  }
}

/** « Compris »: the reset recorded is acknowledged, then read again. */
export async function acknowledgeStoreReset(): Promise<CommandError | null> {
  const result = await guarded(() => api.acknowledgeStoreReset());
  await refreshStoreReset();
  return result.ok ? null : result.error;
}

/**
 * Signs out and erases this device: revoked on the instance, keys and
 * local data deleted. Once it is revoked the user is signed out, and told
 * what became of the data. Returns the error when the instance did not
 * confirm the revocation: nothing was erased.
 */
export async function eraseThisDevice(): Promise<CommandError | null> {
  // Read now: the instance's revocation notice can sign the window out
  // before the command returns.
  const handle = session.account?.handle;
  if (handle === undefined) {
    return null;
  }
  const result = await guarded(() => api.eraseDevice());
  if (result.ok) {
    erased(handle, result.value);
    return null;
  }
  // Not revoked as far as is known: nothing was erased, and it can be tried
  // again. A session that ended meanwhile was signed out by `guarded`.
  return result.error;
}
