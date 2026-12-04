import type { UITranslate } from "./use-ui-translation";

// Built-in agents are seeded with English names and descriptions, and an operator
// may rename them, so both are shown exactly as stored.
export function agentDisplayName(agent: { key: string; name: string }, _ui: (key: string) => string): string {
  return agent.name;
}

export function agentDisplayDescription(agent: { key: string; description?: string }, _ui: UITranslate): string {
  return agent.description ?? "";
}
