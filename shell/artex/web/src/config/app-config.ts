import { resolveLocale } from "@/i18n/config";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

// 브라우저 탭 제목·검색엔진 메타 설명. layout.tsx 의 정적 metadata 로 들어가 모든
// 페이지의 <title>·<meta name="description"> 에 렌더된다. Cardinalize = ARTEX 껍데기
// 기반 + 멀티엔진 융합 코어.
const META_BY_LOCALE = {
  ko: {
    title: "Cardinalize: 자율 AI 레드팀 콘솔",
    description:
      "ARTEX 기반 다중 AI 에이전트 자율 침투 테스트 · 취약점 진단 · 증거기반 검증 콘솔",
  },
} as const;

export const APP_CONFIG = {
  name: "Cardinalize",
  version: packageJson.version,
  copyright: `© ${currentYear}, Cardinalize.`,
  meta: META_BY_LOCALE[resolveLocale()],
};
