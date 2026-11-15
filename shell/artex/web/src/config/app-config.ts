import { resolveLocale } from "@/i18n/config";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

// 브라우저 탭 제목·검색엔진 메타 설명. layout.tsx 의 정적 metadata 로 들어가 모든
// 페이지의 <title>·<meta name="description"> 에 렌더되므로, 활성 locale 에 맞춰
// 한국어(ko)·중국어(zh)를 분기한다. Cardinalize = ARTEX 껍데기 기반 + 멀티엔진 융합 코어.
const META_BY_LOCALE = {
  ko: {
    title: "Cardinalize: 자율 AI 레드팀 콘솔",
    description:
      "ARTEX 기반 다중 AI 에이전트 자율 침투 테스트 · 취약점 진단 · 증거기반 검증 콘솔",
  },
  zh: {
    title: "Cardinalize — 自主 AI 红队控制台",
    description: "基于 ARTEX 的多智能体自主渗透测试、漏洞诊断与证据验证控制台",
  },
} as const;

export const APP_CONFIG = {
  name: "Cardinalize",
  version: packageJson.version,
  copyright: `© ${currentYear}, Cardinalize.`,
  meta: META_BY_LOCALE[resolveLocale()],
};
