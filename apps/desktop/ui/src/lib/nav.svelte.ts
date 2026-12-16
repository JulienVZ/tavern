// SPDX-License-Identifier: AGPL-3.0-or-later

// What the main view of the signed-in window shows (task 12).

export type View = "conversations" | "friends" | "settings";

/** The tabs of the settings. */
export type SettingsTab = "account" | "devices" | "appearance" | "admin";

export const nav = $state({
  view: "conversations" as View,
  settingsTab: "account" as SettingsTab,
  /** The conversation shown in the "conversations" view, if any. */
  conversation: null as string | null,
  /** The conversation whose trust screen is shown in its place, if any. */
  trust: null as string | null,
});

/** Brings the element `id` into sight once drawn. */
function reveal(id: string): void {
  queueMicrotask(() => {
    requestAnimationFrame(() => {
      document.getElementById(id)?.scrollIntoView({ block: "start" });
    });
  });
}

/**
 * Moves the focus to the element `id` once drawn: a view that replaces
 * another would otherwise leave it on the page, its button gone.
 */
export function focusLater(id: string): void {
  queueMicrotask(() => {
    requestAnimationFrame(() => {
      document.getElementById(id)?.focus();
    });
  });
}

/** Shows `view`. */
export function show(view: View): void {
  nav.view = view;
}

/** Shows the conversation `id`. */
export function openConversation(id: string): void {
  nav.view = "conversations";
  nav.conversation = id;
  nav.trust = null;
}

/** Shows the trust screen of the conversation `id`. */
export function openTrust(id: string): void {
  nav.view = "conversations";
  nav.conversation = id;
  nav.trust = id;
  focusLater(`trust-back-${id}`);
}

/** Leaves the trust screen of `id` for its conversation, back on its Security button. */
export function closeTrust(id: string): void {
  openConversation(id);
  focusLater(`security-${id}`);
}

/** Shows the settings at `tab`, then the element `id` in it, if given. */
export function openSettings(tab: SettingsTab, id?: string): void {
  nav.view = "settings";
  nav.settingsTab = tab;
  if (id !== undefined) {
    reveal(id);
  }
}
