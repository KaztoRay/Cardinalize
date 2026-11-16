export const mentionKinds = [
  { kind: "finding", label: "취약점", alias: "finding" },
  { kind: "asset", label: "자산", alias: "asset" },
  { kind: "company", label: "기업", alias: "company" },
  { kind: "endpoint", label: "엔드포인트", alias: "api" },
  { kind: "ip", label: "IP", alias: "ip" },
  { kind: "app", label: "앱", alias: "app" },
  { kind: "root_domain", label: "도메인", alias: "domain" },
  { kind: "subdomain", label: "서브도메인", alias: "subdomain" },
  { kind: "service", label: "서비스", alias: "service" },
] as const;

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

// label(한국어 라벨) → kind. 긴 라벨을 먼저 매칭하도록 정렬해
// "서브도메인"이 "도메인"보다 우선 매칭되게 한다.
const labelToKind = new Map<string, MentionKind>(
  mentionKinds.map((k) => [k.label, k.kind] as [string, MentionKind]),
);
const mentionLabelAlternation = [...labelToKind.keys()]
  .sort((a, b) => b.length - a.length)
  .map((l) => l.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
  .join("|");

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
  for (const item of mentionKinds) {
    for (const alias of [item.label.toLowerCase(), item.alias]) {
      if (text === alias || text.startsWith(`${alias} `) || (/[^a-z]/.test(alias) && text.startsWith(alias))) {
        return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
      }
    }
  }
  const categories = mentionKinds.filter(
    (item) => item.label.toLowerCase().startsWith(text) || item.alias.startsWith(text),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionToken(item: ChatMention) {
  const kind = mentionKinds.find((entry) => entry.kind === item.kind)?.label ?? "자산";
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "（" : "）"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  return `@[${kind}#${item.id} ${label}]`;
}

export interface SelectedMention {
  token: string;
  kind: MentionKind;
  id: string;
  text: string;
  start: number;
}

// 토큰의 분류 라벨은 백엔드와 공유하는 한국어 와이어 포맷이다(server/chat_mentions.go
// 의 chatMentionPattern 과 동일). 화면 표시 분류명은 소비 컴포넌트가 mentionTextarea.kind
// 로 처리한다.
export function selectedMentions(value: string): SelectedMention[] {
  const re = new RegExp(`@\\[(${mentionLabelAlternation})#([0-9]+)(?: ([^\\]\\r\\n]*))?\\]`, "g");
  return [...value.matchAll(re)].map((match) => ({
    token: match[0],
    kind: labelToKind.get(match[1]) ?? "asset",
    id: match[2],
    text: match[3] ?? "",
    start: match.index,
  }));
}
