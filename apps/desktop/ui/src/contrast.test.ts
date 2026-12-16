// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import css from "./app.css?raw";

// Every pair of colours the interface puts text on, read from the tokens of
// `app.css` itself, in both themes (task 12, plan §1.3). Text needs 4.5:1
// (WCAG 2.1 AA); a graphic element that alone carries information, 3:1.

type Tokens = Record<string, string>;

/** The custom properties declared in the block that `selector` opens. */
function block(selector: string): Tokens {
  const start = css.indexOf(`${selector} {`);
  expect(start, selector).toBeGreaterThanOrEqual(0);
  const end = css.indexOf("}", start);
  const tokens: Tokens = {};
  for (const match of css.slice(start, end).matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) {
    tokens[match[1] as string] = (match[2] as string).toLowerCase();
  }
  return tokens;
}

const themes: Record<"light" | "dark", Tokens> = {
  dark: block(':root[data-theme="dark"]'),
  light: block(':root[data-theme="light"]'),
};

function channel(value: number): number {
  const c = value / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((at) => channel(parseInt(hex.slice(at, at + 2), 16)));
  return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (b ?? 0);
}

/** The WCAG contrast ratio of two colours. */
export function ratio(a: string, b: string): number {
  const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((light ?? 0) + 0.05) / ((dark ?? 0) + 0.05);
}

const TEXT = 4.5;
const GRAPHIC = 3;

/** [foreground, background, minimum], in both themes. */
const both: [string, string, number][] = [
  ...["--bg", "--surface", "--raised", "--accent-tint", "--chip"].map(
    (bg): [string, string, number] => ["--text", bg, TEXT],
  ),
  ...["--bg", "--surface", "--raised", "--chip"].map(
    (bg): [string, string, number] => ["--text-2", bg, TEXT],
  ),
  ["--text-3", "--surface", TEXT],
  ["--text-3", "--raised", TEXT],
  ...["--bg", "--surface", "--raised", "--accent-tint"].map(
    (bg): [string, string, number] => ["--accent-text", bg, TEXT],
  ),
  ["--on-accent", "--accent", TEXT],
  ["--alarm-text", "--alarm-tint", TEXT],
  ["--alarm-text", "--surface", TEXT],
  ["--alarm-text", "--bg", TEXT],
  ["--on-accent", "--alarm-button", TEXT],
  ["--warn-text", "--warn-tint", TEXT],
  ["--on-accent", "--warn-button", TEXT],
  ["--info-text", "--info-tint", TEXT],
  ["--on-accent", "--info-button", TEXT],
  // The banners (task 12, plan §3) and the list's pills: each level's text on
  // its tint (above), white on its button (above), and the graphic elements
  // that carry its level: the dot and the button, on the tint. A neutral
  // banner and its pill are text and quieter text on the surface (above), its
  // dot on the surface. A secondary action is the level's text on the tint.
  // Borders only frame the tint, which already sets the banner apart: they
  // carry nothing and need no ratio (WCAG 1.4.11).
  ["--alarm-button", "--alarm-tint", GRAPHIC],
  ["--warn-button", "--warn-tint", GRAPHIC],
  ["--info-button", "--info-tint", GRAPHIC],
  ["--neutral-dot", "--surface", GRAPHIC],
  ["--accent", "--surface", GRAPHIC],
  // Graphic elements: the active tab's underline, the radio button, the
  // border of a message not sent, the warning's dot.
  ["--accent", "--bg", GRAPHIC],
  ["--alarm-button", "--surface", GRAPHIC],
  ["--warn-dot", "--warn-tint", GRAPHIC],
];

/** Pairs of one theme only. */
const only: Record<"light" | "dark", [string, string, number][]> = {
  light: [
    ["--text-2", "--alarm-tint", TEXT],
    ["--alarm-button", "--bg", GRAPHIC],
  ],
  // In the dark theme the hint text sits on the window's background too.
  dark: [
    ["--text-3", "--bg", TEXT],
    ["--info-text", "--bg", TEXT],
  ],
};

describe("contrast", () => {
  it("computes the WCAG ratio", () => {
    expect(ratio("#ffffff", "#000000")).toBeCloseTo(21, 5);
    expect(ratio("#ffffff", "#2563eb")).toBeCloseTo(5.17, 2);
    expect(ratio("#6b7280", "#f3f4f6")).toBeCloseTo(4.39, 2);
  });

  for (const theme of ["light", "dark"] as const) {
    it(`holds for every pair of the ${theme} theme`, () => {
      const tokens = themes[theme];
      expect(Object.keys(tokens).length).toBeGreaterThan(20);
      const failing = [...both, ...only[theme]]
        .map(([fg, bg, minimum]) => {
          const [a, b] = [tokens[fg], tokens[bg]];
          expect(a, `${theme} ${fg}`).toBeDefined();
          expect(b, `${theme} ${bg}`).toBeDefined();
          return { pair: `${fg} on ${bg}`, ratio: ratio(a as string, b as string), minimum };
        })
        .filter((pair) => pair.ratio < pair.minimum);
      expect(failing).toEqual([]);
    });
  }

  it("names the same tokens in both themes", () => {
    expect(Object.keys(themes.light).sort()).toEqual(Object.keys(themes.dark).sort());
  });
});
