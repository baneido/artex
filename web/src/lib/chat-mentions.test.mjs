import { activeMention, mentionSearch, mentionToken, selectedMentions } from "./chat-mentions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("mention trigger supports Chinese and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("picked @[Finding#1 X]", 21), null);
  assert.deepEqual(activeMention("see @finding trailing text", 12), { start: 4, end: 12, query: "finding" });
  assert.equal(activeMention("@finding\nnext line", 18), null);
});

test("categories, aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("fin").categories[0].kind, "finding");
  assert.equal(mentionSearch("finding").kind, "finding");
  assert.equal(mentionSearch("Finding SQL injection").query, "SQL injection");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("api GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("tokens roundtrip labels and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: 12, label: "Title[1]\nDescription" });
  const second = mentionToken({ kind: "ip", id: 13, label: "192.0.2.1" });
  const value = `analyze ${first} and ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].label, "Finding #12 · Title(1) Description");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});

test("all mention kinds use stable tokens and recognize their legacy Chinese form", () => {
  const kinds = ["finding", "asset", "company", "endpoint", "ip", "app", "root_domain", "subdomain", "service"];
  const legacy = ["漏洞", "资产", "企业", "接口", "IP", "应用", "Domain", "子域名", "服务"];
  for (const [i, kind] of kinds.entries()) {
    const token = mentionToken({ kind, id: i + 1, label: "Keep 用户名称" });
    assert.ok(token.startsWith("@[" + kind + "#"));
    const english = (key) => "Translated " + key;
    assert.equal(
      selectedMentions(token, english)[0].label,
      "Translated mention." + kind + " #" + (i + 1) + " · Keep 用户名称",
    );
    assert.equal(
      selectedMentions("@[" + legacy[i] + "#" + (i + 1) + "]", english)[0].label,
      "Translated mention." + kind + " #" + (i + 1),
    );
  }
});
test("English display names and old aliases select the same categories", () => {
  for (const [query, kind] of [
    ["Endpoint GET /api", "endpoint"],
    ["api GET /api", "endpoint"],
    ["Application Example", "app"],
    ["Root domain example.com", "root_domain"],
    ["root_domain example.com", "root_domain"],
  ]) {
    const result = mentionSearch(query);
    assert.equal(result.kind, kind);
    assert.notEqual(result.query, query);
  }
  assert.equal(mentionSearch("application").kind, "app");
  assert.equal(mentionSearch("root d").categories[0].kind, "root_domain");
  assert.equal(selectedMentions("@[unknown#2]").length, 0);
});
