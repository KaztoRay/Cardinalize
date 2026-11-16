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

// 과거(중국어) 와이어 라벨 → kind. 한국어 라벨로 전환하기 전에 저장된 토큰을 계속
// 인식하기 위한 하위호환 매핑이다(백엔드 server/chat_mentions.go 와 동일하게 유지).
const legacyLabelToKind: Record<string, MentionKind> = {
  漏洞: "finding",
  资产: "asset",
  企业: "company",
  接口: "endpoint",
  应用: "app",
  域名: "root_domain",
  子域名: "subdomain",
  服务: "service",
};

// label(한국어 현행 + 중국어 레거시) → kind. 긴 라벨을 먼저 매칭하도록 정렬해
// "하위도메인"이 "도메인"보다, "子域名"이 "域名"보다 우선 매칭되게 한다.
const labelToKind = new Map<string, MentionKind>([
  ...mentionKinds.map((k) => [k.label, k.kind] as [string, MentionKind]),
  ...(Object.entries(legacyLabelToKind) as [string, MentionKind][]),
]);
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

// 토큰의 분류 라벨은 백엔드와 공유하는 와이어 포맷이며, 현행은 한국어이고 과거 중국어
// 라벨도 하위호환으로 함께 인식한다(server/chat_mentions.go 의 chatMentionPattern 과 동일).
// 화면 표시 분류명은 소비 컴포넌트가 mentionTextarea.kind 로 한국어화한다.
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
