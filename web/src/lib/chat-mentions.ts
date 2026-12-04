// `label` is the display name and a search alias; `alias` is a shorter search alias.
export const mentionKinds = [
  { kind: "finding", label: "Finding", alias: "finding" },
  { kind: "asset", label: "Asset", alias: "asset" },
  { kind: "company", label: "Company", alias: "company" },
  { kind: "endpoint", label: "Endpoint", alias: "api" },
  { kind: "ip", label: "IP", alias: "ip" },
  { kind: "app", label: "Application", alias: "app" },
  { kind: "root_domain", label: "Root domain", alias: "domain" },
  { kind: "subdomain", label: "Subdomain", alias: "subdomain" },
  { kind: "service", label: "Service", alias: "service" },
] as const;

// Token spellings written by earlier builds and still present in saved drafts and
// conversation history: the Chinese kind names, and the "Domain" kind name.
const legacyMentionKinds: Record<string, MentionKind> = {
  漏洞: "finding",
  资产: "asset",
  企业: "company",
  接口: "endpoint",
  应用: "app",
  域名: "root_domain",
  子域名: "subdomain",
  服务: "service",
  domain: "root_domain",
};

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

export function activeMention(value: string, caret: number) {
  const before = value.slice(0, caret);
  const start = before.lastIndexOf("@");
  if (start < 0 || (start > 0 && /[\w.+/-]/.test(before[start - 1]))) return null;
  const query = before.slice(start + 1);
  if (/[[\]\r\n@]/.test(query) || query.length > 220) return null;
  return { start, end: caret, query };
}

export function mentionSearch(query: string) {
  const text = query.trimStart().toLowerCase();
  const aliases = mentionKinds
    .flatMap((item) =>
      [...new Set([item.label.toLowerCase(), item.alias, item.kind])].map((alias) => ({ item, alias })),
    )
    .sort((a, b) => b.alias.length - a.alias.length);
  for (const { item, alias } of aliases) {
    if (text === alias || text.startsWith(`${alias} `)) {
      return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
    }
  }
  const categories = mentionKinds.filter((item) =>
    [item.label.toLowerCase(), item.alias, item.kind].some((alias) => alias.startsWith(text)),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionToken(item: ChatMention) {
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "(" : ")"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  // The stored token carries the stable kind, not a display name.
  return `@[${item.kind}#${item.id} ${label}]`;
}

export function selectedMentions(value: string, translate?: (key: string) => string) {
  const pattern =
    /@\[(finding|asset|company|endpoint|ip|app|root_domain|domain|subdomain|service|漏洞|资产|企业|接口|应用|域名|子域名|服务)#([0-9]+)(?: ([^\]\r\n]*))?\]/gi;
  return [...value.matchAll(pattern)].map((match) => {
    const name = match[1].toLowerCase();
    const entry = mentionKinds.find((item) => item.kind === (legacyMentionKinds[name] ?? name));
    const label = translate ? translate(`mention.${entry?.kind ?? "asset"}`) : (entry?.label ?? match[1]);
    return {
      token: match[0],
      label: `${label} #${match[2]}${match[3] ? ` · ${match[3]}` : ""}`,
      start: match.index,
    };
  });
}
