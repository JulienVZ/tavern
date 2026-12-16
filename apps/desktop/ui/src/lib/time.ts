// SPDX-License-Identifier: AGPL-3.0-or-later

// Times and days of messages, in the user's locale and local time (task 12).

import { currentLocale, t } from "./i18n";

const DAY_MS = 86_400_000;

/** Local midnight of the day of `ms`. */
function startOfDay(ms: number): number {
  const date = new Date(ms);
  date.setHours(0, 0, 0, 0);
  return date.getTime();
}

/** Whole local days from the day of `ms` to the day of `now` (0 today). */
export function daysAgo(ms: number, now: number): number {
  // Rounded: a day with a change of summer time lasts 23 or 25 hours.
  return Math.round((startOfDay(now) - startOfDay(ms)) / DAY_MS);
}

/** "14:12". */
export function clock(ms: number): string {
  return new Intl.DateTimeFormat(currentLocale(), { hour: "2-digit", minute: "2-digit" }).format(
    new Date(ms),
  );
}

/** The time of a conversation in the list: today's hour, "Yesterday", the day this week, else the date. */
export function listTime(ms: number, now: number): string {
  const days = daysAgo(ms, now);
  if (days <= 0) {
    return clock(ms);
  }
  if (days === 1) {
    return t("time.yesterday");
  }
  const locale = currentLocale();
  if (days < 7) {
    return new Intl.DateTimeFormat(locale, { weekday: "short" }).format(new Date(ms));
  }
  const sameYear = new Date(ms).getFullYear() === new Date(now).getFullYear();
  return new Intl.DateTimeFormat(locale, {
    day: "numeric",
    month: "short",
    ...(sameYear ? {} : { year: "numeric" }),
  }).format(new Date(ms));
}

/** The label of a day between messages: "Today", "Yesterday", else the date. */
export function dayLabel(ms: number, now: number): string {
  const days = daysAgo(ms, now);
  if (days <= 0) {
    return t("time.today");
  }
  if (days === 1) {
    return t("time.yesterday");
  }
  return new Intl.DateTimeFormat(currentLocale(), { dateStyle: "long" }).format(new Date(ms));
}

/** Whether `a` and `b` fall on the same local day. */
export function sameDay(a: number, b: number): boolean {
  return startOfDay(a) === startOfDay(b);
}
