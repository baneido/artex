import type { UITranslate } from "./use-ui-translation";

// The backend already answers in English, so server-owned text is shown as it
// arrives. These helpers stay as the single place where such text enters the UI.
export function translateFixedUIText(text: string, _ui: UITranslate): string {
  return text;
}

export function repeaterGroupLabel(group: { id: string; name: string }, _ui: UITranslate): string {
  return group.name;
}
