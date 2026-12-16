// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it } from "vitest";

import { setLocale } from "./i18n";
import { clock, dayLabel, daysAgo, listTime, sameDay } from "./time";

// Local times: the formats are those of the user's clock.
const now = new Date(2026, 11, 16, 15, 30).getTime();

beforeEach(() => {
  setLocale("en");
});

describe("times", () => {
  it("count local days", () => {
    expect(daysAgo(new Date(2026, 11, 16, 0, 1).getTime(), now)).toBe(0);
    expect(daysAgo(new Date(2026, 11, 15, 23, 59).getTime(), now)).toBe(1);
    // Across the change to summer time (a day of 23 hours).
    expect(daysAgo(new Date(2026, 2, 28, 12).getTime(), new Date(2026, 2, 30, 12).getTime())).toBe(2);
    expect(sameDay(new Date(2026, 11, 16, 1).getTime(), now)).toBe(true);
  });

  it("in the list: the hour today, yesterday, the day this week, else the date", () => {
    expect(listTime(new Date(2026, 11, 16, 14, 12).getTime(), now)).toBe(
      clock(new Date(2026, 11, 16, 14, 12).getTime()),
    );
    expect(listTime(new Date(2026, 11, 15, 9).getTime(), now)).toBe("Yesterday");
    expect(listTime(new Date(2026, 11, 14, 9).getTime(), now)).toBe("Mon");
    expect(listTime(new Date(2026, 11, 2, 9).getTime(), now)).toBe("Dec 2");
    expect(listTime(new Date(2025, 11, 2, 9).getTime(), now)).toBe("Dec 2, 2025");
    setLocale("fr");
    expect(listTime(new Date(2026, 11, 15, 9).getTime(), now)).toBe("Hier");
    expect(listTime(new Date(2026, 11, 9, 9).getTime(), now)).toBe("9 déc.");
  });

  it("between messages: today, yesterday, else the date", () => {
    expect(dayLabel(new Date(2026, 11, 16, 9).getTime(), now)).toBe("Today");
    expect(dayLabel(new Date(2026, 11, 15, 9).getTime(), now)).toBe("Yesterday");
    expect(dayLabel(new Date(2026, 11, 9, 9).getTime(), now)).toBe("December 9, 2026");
  });
});
