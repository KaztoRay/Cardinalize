"use client";

import * as React from "react";

import { DownloadIcon, Loader2Icon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { FindingVerdict } from "@/lib/types";

// vulnclass → Cardinalize 검증기 종류(백엔드와 동일 매핑)
const KIND_BY_CLASS: Record<string, string> = {
  sqli: "sqli",
  sql_injection: "sqli",
  xss: "xss",
  reflected_xss: "xss",
  stored_xss: "xss",
  ssrf: "ssrf",
  open_redirect: "redirect",
  redirect: "redirect",
  path_traversal: "lfi",
  directory_traversal: "lfi",
  lfi: "lfi",
};

const SUPPORTED = ["sqli", "xss", "ssrf", "redirect", "lfi"];

function statusTone(s?: string): string {
  switch (s) {
    case "confirmed":
      return "border-emerald-500/50 text-emerald-600 dark:text-emerald-400";
    case "plausible":
      return "border-amber-500/50 text-amber-600 dark:text-amber-400";
    case "refuted":
      return "border-destructive/50 text-destructive";
    default:
      return "border-muted-foreground/40 text-muted-foreground";
  }
}

const statusLabel: Record<string, string> = {
  confirmed: "확정 (CONFIRMED)",
  plausible: "가능성 (PLAUSIBLE)",
  refuted: "반증 (REFUTED)",
  unverified: "미검증",
};

export function FindingVerifyPanel({
  findingId,
  vulnclass,
  contextTask,
  readOnly,
}: {
  findingId: string;
  vulnclass: string;
  contextTask?: string;
  readOnly?: boolean;
}) {
  const [url, setUrl] = React.useState("");
  const [param, setParam] = React.useState("");
  const [kind, setKind] = React.useState(KIND_BY_CLASS[vulnclass?.toLowerCase()] ?? "");
  const [verdict, setVerdict] = React.useState<FindingVerdict | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);

  async function exportReport() {
    setExporting(true);
    try {
      await api.exportFindingReport(findingId);
      toast.success("리포트(.md)를 내보냈습니다");
    } catch (e) {
      toast.error(`내보내기 실패: ${(e as Error).message}`);
    } finally {
      setExporting(false);
    }
  }

  // 캐시된 판정 + 트래픽에서 대상 URL 프리필
  React.useEffect(() => {
    let alive = true;
    void api
      .findingVerdict(findingId)
      .then((r) => {
        if (alive && r.verdict) {
          setVerdict(r.verdict);
          setUrl((u) => u || r.verdict?.target || "");
          setKind((k) => k || r.verdict?.kind || "");
        }
      })
      .catch(() => {});
    void api
      .findingTraffic(findingId, contextTask)
      .then((tr) => {
        const first = tr.bindings?.find((b) => b.snapshot?.url)?.snapshot?.url;
        if (alive && first) setUrl((u) => u || first);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [findingId, contextTask]);

  const unsupported = kind !== "" && !SUPPORTED.includes(kind);

  async function run() {
    if (!url.trim()) {
      toast.error("대상 URL을 입력해 주세요");
      return;
    }
    setBusy(true);
    try {
      const r = await api.verifyFinding(findingId, {
        url: url.trim(),
        param: param.trim() || undefined,
        kind: kind.trim() || undefined,
      });
      setVerdict(r.verdict);
      if (r.verdict.status === "confirmed") toast.success("검증 완료: CONFIRMED");
      else toast.message(`검증 완료: ${statusLabel[r.verdict.status] ?? r.verdict.status}`);
    } catch (e) {
      toast.error(`검증 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-lg border p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 font-medium text-sm">
          <ShieldCheckIcon className="size-4" /> Cardinalize 검증
        </h3>
        <div className="flex items-center gap-2">
          {verdict && (
            <Badge variant="outline" className={statusTone(verdict.status)}>
              {statusLabel[verdict.status] ?? verdict.status}
              {verdict.status === "confirmed" ? ` · 신뢰도 ${(verdict.confidence * 100).toFixed(0)}%` : ""}
            </Badge>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={() => void exportReport()}
            disabled={exporting}
            title="버그바운티 제출용 Markdown 리포트 내보내기"
          >
            {exporting ? <Loader2Icon className="animate-spin" /> : <DownloadIcon />} 리포트 .md
          </Button>
        </div>
      </div>
      <p className="mt-1 text-muted-foreground text-xs leading-relaxed">
        결정적 검증기로 익스플로잇을 실제 재현해 확정합니다(비파괴 증명). 범위 내 대상만, 쿼리 파라미터가 있는
        URL에 대해 동작합니다. SQLi·XSS·SSRF·오픈리다이렉트·경로탐방을 지원합니다.
      </p>

      {unsupported ? (
        <p className="mt-3 text-muted-foreground text-xs">
          이 취약점 클래스(<code className="rounded bg-muted px-1">{vulnclass}</code>)에는 결정적 검증기가 아직
          없습니다.
        </p>
      ) : (
        <div className="mt-3 grid gap-2">
          <div className="grid gap-1">
            <Label className="text-xs" htmlFor={`vurl-${findingId}`}>
              대상 URL (쿼리 파라미터 포함)
            </Label>
            <Input
              id={`vurl-${findingId}`}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://target/path?param=value"
              disabled={readOnly}
            />
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid min-w-32 flex-1 gap-1">
              <Label className="text-xs" htmlFor={`vparam-${findingId}`}>
                주입 파라미터 (비우면 자동)
              </Label>
              <Input
                id={`vparam-${findingId}`}
                value={param}
                onChange={(e) => setParam(e.target.value)}
                placeholder="id"
                disabled={readOnly}
              />
            </div>
            <div className="grid min-w-28 gap-1">
              <Label className="text-xs" htmlFor={`vkind-${findingId}`}>
                검증기
              </Label>
              <Input
                id={`vkind-${findingId}`}
                value={kind}
                onChange={(e) => setKind(e.target.value)}
                placeholder="sqli"
                disabled={readOnly}
              />
            </div>
            <Button size="sm" onClick={() => void run()} disabled={busy || readOnly}>
              {busy ? <Loader2Icon className="animate-spin" /> : <ShieldCheckIcon />} 검증 실행
            </Button>
          </div>
        </div>
      )}

      {verdict && (
        <div className="mt-3 grid gap-1 rounded-lg border bg-muted/30 p-3 text-xs">
          <div className="text-muted-foreground">
            {verdict.detail} {verdict.reproductions > 0 ? `· 재현 ${verdict.reproductions}회` : ""}
          </div>
          {verdict.evidence && verdict.evidence.length > 0 && (
            <div className="mt-1 grid gap-0.5">
              {verdict.evidence.map((e) => (
                <div key={e.id} className="font-mono text-[11px] text-muted-foreground">
                  <span className="text-foreground">{e.kind}</span> {e.summary}
                </div>
              ))}
            </div>
          )}
          <div className="mt-1 text-[11px] text-muted-foreground">
            {new Date(verdict.verified_at).toLocaleString("ko-KR")}
          </div>
        </div>
      )}
    </div>
  );
}
