// SPDX-License-Identifier: AGPL-3.0-or-later

// What the main view of the signed-in window shows (task 12).

export type View = "conversations" | "friends" | "settings";

export const nav = $state({
  view: "conversations" as View,
});

/** Shows `view`, then brings the element `id` into sight once drawn. */
export function show(view: View, id?: string): void {
  nav.view = view;
  if (id !== undefined) {
    // After the view is drawn.
    queueMicrotask(() => {
      requestAnimationFrame(() => {
        document.getElementById(id)?.scrollIntoView({ block: "start" });
      });
    });
  }
}
