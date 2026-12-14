// Messages for features ported from ARTEX-Ultra (fork-only). Kept in their own
// module so upstream syncs do not conflict with the shared catalogs; the Japanese
// text lives in ja.json under the same keys.
export const ultraMessages = {
  "ultra.llm.magpieHint":
    "Magpie routing group: use group/<id> as the model. The members and smart/order/rotate/usage/pace strategy stay in Magpie.",
  "ultra.llm.groupRequired": "Enter a routing group after group/ (for example group/daily-coding)",
  "ultra.llm.gateway.label": "Local model gateway",
  "ultra.llm.gateway.hint": "Choose a detected local router, or add any OpenAI/Anthropic-compatible endpoint below.",
  "ultra.llm.gateway.detected": "Detected · {{n}} models",
  "ultra.llm.gateway.customHint":
    "Green means the loopback port answered. CC Switch/CCR may need their own key; Magpie uses group/<id> as the model.",
  "ultra.llm.gateway.loadFailed": "Gateway discovery failed: {{msg}}",
};
