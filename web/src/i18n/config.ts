// The console ships in English upstream. This fork adds a Japanese catalog
// (ja.json) and serves it by default; build with NEXT_PUBLIC_ARTEX_LOCALE=en for English.
export const SUPPORTED_LOCALES = ["en", "ja"] as const;
export type AppLocale = (typeof SUPPORTED_LOCALES)[number];
export const DEFAULT_LOCALE: AppLocale = process.env.NEXT_PUBLIC_ARTEX_LOCALE === "en" ? "en" : "ja";

export function resolveLocale(_value?: string | null): AppLocale {
  return DEFAULT_LOCALE;
}
