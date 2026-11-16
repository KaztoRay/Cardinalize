"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { IntelStatus } from "@/lib/types";

function fmtTime(s?: string): string {
  if (!s || s.startsWith("0001-01-01")) return "아직 없음";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? "아직 없음" : d.toLocaleString();
}

export function IntelStatusPanel() {
  const [status, setStatus] = React.useState<IntelStatus | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      setStatus(await api.intelStatus());
    } catch {
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 10000); // live-poll while refreshing
    return () => clearInterval(t);
  }, [load]);

  async function refresh() {
    try {
      await api.refreshIntel();
      toast.success("위협 인텔 갱신을 시작했습니다");
      void load();
    } catch (e) {
      toast.error(`갱신 실패: ${(e as Error).message}`);
    }
  }

  const cards: { key: string; label: string; count?: number; sub: string }[] = [
    {
      key: "cve",
      label: "CVE (NVD)",
      count: status?.cve?.count,
      sub: `기준 시점 ${fmtTime(status?.cve?.high_water)}`,
    },
    {
      key: "cwe",
      label: "CWE (MITRE)",
      count: status?.cwe?.count,
      sub: status?.cwe?.version ? `카탈로그 v${status.cwe.version}` : "—",
    },
    {
      key: "kev",
      label: "KEV (CISA)",
      count: status?.kev?.count,
      sub: status?.kev?.released ? `릴리스 ${status.kev.released}` : "—",
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-0.5">
          <h2 className="flex items-center gap-2 font-semibold text-lg tracking-tight">
            <ShieldAlertIcon className="size-4" /> 위협 인텔리전스
          </h2>
          <p className="text-muted-foreground text-sm">
            로그인할 때마다 CVE(NVD)·CWE(MITRE)·KEV(CISA)를 증분으로 받아와 최신 상태를 유지합니다.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {status?.refreshing && (
            <Badge variant="outline" className="border-sky-500/50 text-sky-600 dark:text-sky-400">
              <Loader2Icon className="mr-1 size-3 animate-spin" /> 갱신 중
            </Badge>
          )}
          <Button size="sm" variant="outline" onClick={() => void refresh()} disabled={loading}>
            <RefreshCwIcon /> 지금 갱신
          </Button>
        </div>
      </div>

      {status && status.enabled === false && (
        <div className="rounded-lg border border-amber-500/50 bg-amber-500/5 p-3 text-amber-700 text-sm dark:text-amber-400">
          위협 인텔 저장소를 초기화하지 못했습니다.
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        {cards.map((c) => (
          <div key={c.key} className="rounded-lg border p-4">
            <div className="text-muted-foreground text-xs">{c.label}</div>
            <div className="mt-1 font-semibold text-2xl tabular-nums">
              {c.count == null ? "—" : c.count.toLocaleString()}
            </div>
            <div className="mt-1 text-muted-foreground text-xs">{c.sub}</div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted-foreground text-xs">
        <span>마지막 갱신: {fmtTime(status?.last_refresh)}</span>
        {status?.last_error ? (
          <span className="text-amber-600 dark:text-amber-400">
            최근 소스 오류: {status.last_error.slice(0, 120)}
          </span>
        ) : null}
      </div>
      <p className="text-muted-foreground text-xs leading-relaxed">
        CVE는 NVD 레이트리밋 때문에 갱신당 상한을 두고 증분으로 받아옵니다(다음 로그인에서 이어서 수집). 전체
        과거 CVE 시드가 필요하면 NVD API 키(<code className="rounded bg-muted px-1">CARDINALIZE_INTEL_NVD_API_KEY</code>)를
        설정하세요.
      </p>
    </div>
  );
}
