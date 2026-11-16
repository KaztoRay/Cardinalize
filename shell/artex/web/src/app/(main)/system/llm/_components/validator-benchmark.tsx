"use client";

import * as React from "react";

import { Loader2Icon, PlayIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { BenchmarkStatus } from "@/lib/types";

const pct = (x?: number) => (x == null ? "—" : `${(x * 100).toFixed(1)}%`);

function outcomeTone(o: string): string {
  switch (o) {
    case "TP":
      return "border-emerald-500/50 text-emerald-600 dark:text-emerald-400";
    case "TN":
      return "border-sky-500/50 text-sky-600 dark:text-sky-400";
    case "FP":
      return "border-destructive/50 text-destructive";
    case "FN":
      return "border-amber-500/50 text-amber-600 dark:text-amber-400";
    default:
      return "border-muted-foreground/40 text-muted-foreground";
  }
}

export function ValidatorBenchmarkPanel() {
  const [status, setStatus] = React.useState<BenchmarkStatus | null>(null);

  const load = React.useCallback(async () => {
    try {
      setStatus(await api.benchmarkStatus());
    } catch {
      setStatus(null);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [load]);

  async function run() {
    try {
      await api.runBenchmark();
      toast.success("검증기 벤치마크를 시작했습니다");
      void load();
    } catch (e) {
      toast.error(`실행 실패: ${(e as Error).message}`);
    }
  }

  const s = status?.summary;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-0.5">
          <h2 className="flex items-center gap-2 font-semibold text-lg tracking-tight">
            <ShieldCheckIcon className="size-4" /> 검증기 벤치마크
          </h2>
          <p className="text-muted-foreground text-sm">
            결정적 검증기(프로브)가 취약 타깃을 실제로 재현해 CONFIRMED로 확정하고, 정상 타깃에는
            발동하지 않는지(오탐) 측정합니다. 라벨된 랩(SQLi·XSS·SSRF·오픈리다이렉트·경로탐방)으로 탐지율과
            오탐율을 채점합니다.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {status?.running && (
            <Badge variant="outline" className="border-sky-500/50 text-sky-600 dark:text-sky-400">
              <Loader2Icon className="mr-1 size-3 animate-spin" /> 실행 중
            </Badge>
          )}
          <Button size="sm" onClick={() => void run()} disabled={status?.running}>
            <PlayIcon /> 벤치마크 실행
          </Button>
        </div>
      </div>

      {s ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Metric label="탐지율 (recall)" value={pct(s.detection_rate)} good={s.detection_rate >= 0.99} />
          <Metric label="오탐율" value={pct(s.false_positive_rate)} good={s.false_positive_rate <= 0.001} invert />
          <Metric label="정밀도 (precision)" value={pct(s.precision)} good={s.precision >= 0.99} />
        </div>
      ) : (
        <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
          아직 실행 결과가 없습니다. 「벤치마크 실행」을 눌러 검증기 성능을 측정하세요.
        </div>
      )}

      {status?.cases && status.cases.length > 0 && (
        <div className="overflow-hidden rounded-lg border">
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-muted-foreground text-xs">
              <tr>
                <th className="px-3 py-2 text-left font-medium">케이스</th>
                <th className="px-3 py-2 text-left font-medium">클래스</th>
                <th className="px-3 py-2 text-left font-medium">정답</th>
                <th className="px-3 py-2 text-left font-medium">확정</th>
                <th className="px-3 py-2 text-left font-medium">결과</th>
                <th className="px-3 py-2 text-right font-medium">ms</th>
              </tr>
            </thead>
            <tbody>
              {status.cases.map((c) => (
                <tr key={c.name} className="border-t">
                  <td className="px-3 py-2 font-mono text-xs">{c.name}</td>
                  <td className="px-3 py-2">{c.kind}</td>
                  <td className="px-3 py-2 text-muted-foreground">{c.vulnerable ? "취약" : "정상"}</td>
                  <td className="px-3 py-2">{c.confirmed ? "예" : "아니오"}</td>
                  <td className="px-3 py-2">
                    <Badge variant="outline" className={outcomeTone(c.outcome)}>
                      {c.outcome}
                    </Badge>
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums text-muted-foreground">{c.ms}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {status?.last_error ? (
        <p className="text-amber-600 text-xs dark:text-amber-400">최근 오류: {status.last_error.slice(0, 160)}</p>
      ) : null}
      <p className="text-muted-foreground text-xs leading-relaxed">
        TP=참양성(취약→확정) · TN=참음성(정상→미확정) · FP=오탐(정상→확정) · FN=미탐(취약→미확정). 검증기는
        비파괴적 증명 방식(읽기 전용 boolean/time SQLi, 반사 마커 XSS, 자체 OAST 콜백 SSRF)만 사용합니다.
      </p>
    </div>
  );
}

function Metric({ label, value, good, invert }: { label: string; value: string; good: boolean; invert?: boolean }) {
  const tone = good
    ? invert
      ? "text-sky-600 dark:text-sky-400"
      : "text-emerald-600 dark:text-emerald-400"
    : "text-amber-600 dark:text-amber-400";
  return (
    <div className="rounded-lg border p-4">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className={`mt-1 font-semibold text-2xl tabular-nums ${tone}`}>{value}</div>
    </div>
  );
}
