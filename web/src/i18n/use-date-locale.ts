"use client";

import { enUS } from "date-fns/locale/en-US";

import { DEFAULT_LOCALE } from "./config";

export function useDateLocale() {
  return { locale: DEFAULT_LOCALE, dateLocale: enUS, datePattern: "MMM d, yyyy" };
}
