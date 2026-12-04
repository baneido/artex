import type { TFunction } from "i18next";

import { localizedError } from "./errors";

// Server messages arrive in English and are shown verbatim; coded errors are
// resolved through the message catalog.
export function taskError(error: unknown, translate: TFunction): string {
  return localizedError(error, translate);
}
