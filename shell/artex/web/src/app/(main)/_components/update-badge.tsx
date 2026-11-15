"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { api } from "@/lib/api";

/**
 * 상단 바의"새 버전 있음"안내: 전체 페이지 로드 시 한 번 확인, 업데이트가 있으면 버전 번호 옆에 표시，
 * 클릭 시 시스템 설정 페이지의 '버전 및 업데이트' 카드로 바로 이동。
 *
 * 백엔드의 GitHub 조회 결과는 30분 캐시되므로, 여기서 마운트마다 한 번씩 조회해도 안전함
 * ——인증되지 않은 GitHub API는 시간당/IP당 60회뿐이며, 그 캐시 레이어가 없으면 탭 몇 개만 열어도
 * 할당량을 다 소진해서 나중에 정작 업데이트하려 해도 조회가 안 됨。
 *
 * 쿼리 실패는 일괄 무음 처리: 상단바는 에러 표시 장소가 아니며, 사용자가 설정 페이지에서 「업데이트 확인」을 누르면 원인을 봄。
 */
export function UpdateBadge() {
  const t = useTranslations("header");
  const [latest, setLatest] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .checkUpdate()
      .then((r) => {
        // has_update 이미 포함함"버전 번호 비교 가능"의 판단, 개발 빌드에서는 이 알림이 표시되지 않음。
        if (alive && r.has_update && r.latest) setLatest(r.latest.replace(/^v(?=\d)/, ""));
      })
      .catch(() => {
        // 조용히 처리: 네트워크 없음 / GitHub 속도 제한 모두 상단 바에 오류를 띄우면 안 됨。
      });
    return () => {
      alive = false;
    };
  }, []);

  if (!latest) return null;

  return (
    <Link
      href="/system/settings"
      title={t("updateTitle", { latest })}
      className="inline-flex items-center gap-1.5 rounded-full bg-primary px-2.5 py-1 font-medium text-primary-foreground text-xs transition-opacity hover:opacity-90"
    >
      {/* 브리딩 포인트: 상단 바 요소가 많아 순수 텍스트는 간과되기 쉬우므로 애니메이션으로 한눈에 보이게 함。 */}
      <span className="relative flex size-1.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary-foreground opacity-75" />
        <span className="relative inline-flex size-1.5 rounded-full bg-primary-foreground" />
      </span>
      <ArrowUpCircleIcon className="size-3.5" />
      <span className="hidden sm:inline">{t("updateBadge", { latest })}</span>
      <span className="sm:hidden">{t("updateBadgeShort")}</span>
    </Link>
  );
}
