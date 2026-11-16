// 채널 필드 테이블과 설정 값의 파싱 도구。
//
// 페이지와 분리한 이유는 이 부분이**데이터**뷰가 아님: 각 채널에 어떤 필드가 있는지 기술함、
// 각각 어떤 컨트롤을 쓸지, 그리고 폼 텍스트와 설정 값(JSON) 간 양방향 변환。
// 별도 파일로 분리하면 채널 추가 시 여기만 수정하면 되고 페이지 자체는 고칠 필요 없음。
//
// 본 파일은 순수 데이터 모듈(client component 아님)이므로 호출 불가 useTranslations。
// 따라서 문구를 여기에 하드코딩하지 않고 i18n 키(notifyPage 네임스페이스)로 저장하며, 이를 렌더링하는 쪽이
// 컴포넌트(page.tsx / channel-form.tsx)는 t() 로 파싱——키는 ASCII, 상위의 중국어 원문
// messages/zh.json 에 유지. 채널 유형 표시명은 notifyPage.kind.<kind>。

// 각 채널의 설정 필드 정의。
//
// 여기서는 의도적으로 프론트엔드 필드 표를 유지하며 백엔드가 schema를 내려주지 않음: 백엔드는 담당만
// Validate（필수/포맷), UI가 필요로 하는 것은 레이아웃과 컨트롤 타입이며, 둘은 관심사가 다름。
// 유일한 결합 지점은 secret_keys —— 어떤 필드를 비밀번호 입력창으로 렌더링할지는 백엔드가 지정，
// 채널 구현만이 어떤 값이 자격 증명인지 아므로(위챗 워크의 Webhook 전체가 곧 자격 증명，
// 딩톡은 그중 하나의 secret 일 뿐). 채널 추가 시 여기 항목이 하나 빠지면 폼이 비게 될 뿐，
// 조용히 실패하지 않음(아래 hasFields 가 안내）。
//
// label / help / options[].label notifyPage 네임스페이스 아래의 i18n 키를 저장함，
// placeholder 리터럴 값 유지(URL, 예시, 번역하지 않음）。
export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  /** notifyPage 네임스페이스 하위의 i18n 키 */
  label: string;
  kind: FieldKind;
  placeholder?: string;
  /** notifyPage 네임스페이스 하위의 i18n 키 */
  help?: string;
  /** options[].label i18n 키이기도 함 */
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "field.dingtalk.webhook.label",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "field.dingtalk.secret.label",
      kind: "password",
      help: "field.dingtalk.secret.help",
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "field.feishu.webhook.label",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    { key: "secret", label: "field.feishu.secret.label", kind: "password", help: "field.feishu.secret.help" },
  ],
  wecom: [
    {
      key: "webhook",
      label: "field.wecom.webhook.label",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    {
      key: "url",
      label: "field.webhook.url.label",
      kind: "text",
      placeholder: "https://your-endpoint.example.com/hook",
    },
    {
      key: "method",
      label: "field.webhook.method.label",
      kind: "select",
      options: [
        { value: "POST", label: "field.webhook.method.opt.POST" },
        { value: "PUT", label: "field.webhook.method.opt.PUT" },
        { value: "PATCH", label: "field.webhook.method.opt.PATCH" },
        { value: "GET", label: "field.webhook.method.opt.GET" },
      ],
    },
    { key: "headers", label: "field.webhook.headers.label", kind: "kv", help: "field.webhook.headers.help" },
    {
      key: "body_template",
      label: "field.webhook.body_template.label",
      kind: "textarea",
      help: "field.webhook.body_template.help",
    },
  ],
  telegram: [
    { key: "bot_token", label: "field.telegram.bot_token.label", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "field.telegram.chat_id.label", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "field.telegram.base_url.label",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "field.telegram.base_url.help",
    },
  ],
  email: [
    { key: "host", label: "field.email.host.label", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "field.email.port.label",
      kind: "number",
      placeholder: "587",
      help: "field.email.port.help",
    },
    { key: "username", label: "field.email.username.label", kind: "text" },
    { key: "password", label: "field.email.password.label", kind: "password" },
    { key: "from", label: "field.email.from.label", kind: "text", placeholder: "artex@example.com" },
    { key: "to", label: "field.email.to.label", kind: "list", help: "field.email.to.help" },
    { key: "tls", label: "field.email.tls.label", kind: "switch", help: "field.email.tls.help" },
  ],
};

// value 필터용 min_severity 값이며, label은 notifyPage.severityOpt.* 의 i18n 키。
export const SEVERITY_OPTIONS = [
  { value: "", label: "severityOpt.all" },
  { value: "low", label: "severityOpt.low" },
  { value: "medium", label: "severityOpt.medium" },
  { value: "high", label: "severityOpt.high" },
  { value: "critical", label: "severityOpt.critical" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});

// parseKV 「각 줄」파싱 KEY=VALUE」의 텍스트 영역。
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs 쉼표/공백으로 구분된 id 목록 파싱. 구분자로 전각 쉼표 유지「，」：
// 사용자가 다른 곳에서 전각 쉼표가 있는 목록을 붙여넣을 수 있음, 이것은 입력 파싱 로직이지 표시 문구가 아님。
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords 줄/쉼표로 구분된 키워드 목록 파싱(취약점 유형명에 공백이 있을 수 있어 줄 또는 쉼표로 분리）。
// 입력 파싱용(표시 아님)으로 전각 쉼표 '，'도 구분자로 유지）。
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
