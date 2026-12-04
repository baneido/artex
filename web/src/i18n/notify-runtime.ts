import type { TFunction } from "i18next";

import { localizedError } from "./errors";

// Server and provider messages arrive in English and are shown verbatim; coded
// errors are resolved through the message catalog.
export function notificationError(error: unknown, translate: TFunction): string {
  return localizedError(error, translate);
}
