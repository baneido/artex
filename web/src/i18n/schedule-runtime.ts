import type { TFunction } from "i18next";

// Schedule messages owned by the server, including stored history, arrive in
// English and are shown verbatim.
export function scheduleRuntimeText(value: string, _translate: TFunction): string {
  return value;
}
