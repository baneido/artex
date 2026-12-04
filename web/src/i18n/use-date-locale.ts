"use client";

import { enUS } from "date-fns/locale/en-US";
import { ja } from "date-fns/locale/ja";

import { DEFAULT_LOCALE } from "./config";

export function useDateLocale() {
  if (DEFAULT_LOCALE === "ja") return { locale: DEFAULT_LOCALE, dateLocale: ja, datePattern: "yyyy/MM/dd" };
  return { locale: DEFAULT_LOCALE, dateLocale: enUS, datePattern: "MMM d, yyyy" };
}
