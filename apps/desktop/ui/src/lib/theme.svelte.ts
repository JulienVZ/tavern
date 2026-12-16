// SPDX-License-Identifier: AGPL-3.0-or-later

// The theme of the interface (task 12): light, dark, or the system's. It is
// kept by the Rust side in the profile's settings, readable before any
// sign-in, never in the webview's storage. Applied by `data-theme` on
// <html>, which selects the colour tokens of `app.css`.

import { api, type Theme } from "./api";

export type Shown = "light" | "dark";

export const appearance = $state({
  /** The user's choice. */
  theme: "system" as Theme,
  /** What is shown: the choice, or the system's setting for "system". */
  shown: "dark" as Shown,
});

/** What `theme` shows when the system prefers a dark theme or not. */
export function resolve(theme: Theme, systemDark: boolean): Shown {
  if (theme === "system") {
    return systemDark ? "dark" : "light";
  }
  return theme;
}

let media: MediaQueryList | null = null;

function systemDark(): boolean {
  // Without `matchMedia` (never in the three webviews), dark, as before any
  // setting is known.
  return media === null ? true : media.matches;
}

function show(): void {
  appearance.shown = resolve(appearance.theme, systemDark());
  document.documentElement.dataset.theme = appearance.shown;
}

/** Applies `theme` at once. */
export function applyTheme(theme: Theme): void {
  appearance.theme = theme;
  show();
}

/**
 * Reads the profile's theme and applies it; follows the system's setting
 * while the choice is "system". A setting that cannot be read leaves the
 * system's.
 */
export async function loadAppearance(): Promise<void> {
  if (media === null && typeof window.matchMedia === "function") {
    media = window.matchMedia("(prefers-color-scheme: dark)");
    media.addEventListener("change", show);
  }
  try {
    applyTheme((await api.appearance()).theme);
  } catch {
    applyTheme("system");
  }
}

/** Keeps the user's choice, then applies it; throws if it cannot be kept. */
export async function chooseTheme(theme: Theme): Promise<void> {
  await api.setAppearance({ theme });
  applyTheme(theme);
}

/** For the tests: forgets the system's setting followed. */
export function resetThemeForTests(): void {
  media?.removeEventListener("change", show);
  media = null;
}
