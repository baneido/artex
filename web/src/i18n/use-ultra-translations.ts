"use client";

import { useCallback } from "react";

import { useUITranslation } from "./use-ui-translation";

// Pages ported from ARTEX-Ultra were written against next-intl's
// useTranslations(namespace). This keeps their call sites unchanged and reads
// the messages from the i18next catalog under "ultra.<namespace>.<key>".
export function useUltraTranslations(namespace: string) {
  const { ui } = useUITranslation();
  const t = useCallback(
    (key: string, values?: Record<string, unknown>) => ui(`ultra.${namespace}.${key}`, values),
    [ui, namespace],
  );
  return Object.assign(t, { raw: (key: string) => ui(`ultra.${namespace}.${key}`) });
}
