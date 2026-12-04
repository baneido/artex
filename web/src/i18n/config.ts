// The console ships in English only. The i18next runtime is kept so that product
// messages stay keyed by stable ids instead of being scattered through components.
export const DEFAULT_LOCALE = "en";
export const SUPPORTED_LOCALES = [DEFAULT_LOCALE] as const;
export type AppLocale = (typeof SUPPORTED_LOCALES)[number];

export function resolveLocale(_value?: string | null): AppLocale {
  return DEFAULT_LOCALE;
}
