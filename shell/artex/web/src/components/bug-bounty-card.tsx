"use client";

import * as React from "react";

import { Loader2Icon, ScanTextIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BountyProgram } from "@/lib/types";

// 버그바운티 프로그램 URL(또는 정책 본문)을 주면 LLM이 스코프·규정을 분석해
// 규정 내에서만 동작하는 안전한 작업을 생성한다.
export function BugBountyCard({ onCreated }: { onCreated?: () => void }) {
  const [url, setUrl] = React.useState("");
  const [text, setText] = React.useState("");
  const [showText, setShowText] = React.useState(false);
  const [start, setStart] = React.useState(false);
  const [resolveIps, setResolveIps] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [program, setProgram] = React.useState<BountyProgram | null>(null);
  const [scope, setScope] = React.useState<{ kind: string; value: string }[] | null>(null);
  const [warnings, setWarnings] = React.useState<string[]>([]);

  async function run() {
    const u = url.trim();
    const t = text.trim();
    if (!u && !t) {
      toast.error("프로그램 URL 또는 정책 본문을 입력해 주세요");
      return;
    }
    setBusy(true);
    setScope(null);
    setWarnings([]);
    try {
      const r = await api.analyzeBounty({ url: u || undefined, text: t || undefined, start, resolve_ips: resolveIps });
      setProgram(r.program ?? null);
      if (!r.ok) {
        setWarnings(r.unmapped?.length ? [`매핑 실패 in-scope: ${r.unmapped.join(", ")}`] : []);
        toast.error(r.error ?? "스코프를 도출하지 못했습니다");
        return;
      }
      setScope(r.scope ?? []);
      setWarnings(r.warnings ?? []);
      const started = r.started ? " · 시작됨" : "";
      toast.success(`버그바운티 작업 생성: #${r.task?.id} (범위 ${r.scope?.length ?? 0}개)${started}`);
      if (r.warnings?.length) toast.message(r.warnings.join("\n"));
      onCreated?.();
    } catch (e) {
      toast.error(`분석 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mx-4 lg:mx-6">
      <CardContent className="flex flex-col gap-3 pt-6">
        <div className="grid gap-0.5">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            <ShieldAlertIcon className="size-4" /> 버그바운티 프로그램으로 작업 생성
          </h3>
          <p className="text-muted-foreground text-xs">
            버그바운티 프로그램 정책 페이지 URL(또는 정책 본문)을 주면 LLM이 스코프·금지 규정을 분석합니다. in-scope
            자산은 강제 범위(scope)로 잠기고, out-of-scope·금지 규정은 작업 목표에 명시되어 규정을 벗어나지 않게
            동작합니다.
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-2">
          <div className="relative min-w-56 flex-1">
            <ScanTextIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void run();
              }}
              placeholder="https://hackerone.com/<program>  ·  https://bugcrowd.com/<program>"
              className="pl-8"
              disabled={busy}
            />
          </div>
          <Button onClick={() => void run()} disabled={busy}>
            {busy ? <Loader2Icon className="animate-spin" /> : <ScanTextIcon />} 분석 후 생성
          </Button>
        </div>

        <button
          type="button"
          className="w-fit text-muted-foreground text-xs underline underline-offset-2"
          onClick={() => setShowText((v) => !v)}
        >
          {showText ? "정책 본문 직접 붙여넣기 닫기" : "페이지가 자바스크립트 렌더링이면 정책 본문 직접 붙여넣기"}
        </button>
        {showText && (
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="프로그램 정책/스코프 본문을 붙여넣으세요 (URL 대신 사용)"
            className="min-h-28 font-mono text-xs"
            disabled={busy}
          />
        )}

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <label className="flex items-center gap-1.5">
            <Checkbox checked={start} onCheckedChange={(v) => setStart(v === true)} /> 생성 후 바로 시작
          </label>
          <label className="flex items-center gap-1.5">
            <Checkbox checked={resolveIps} onCheckedChange={(v) => setResolveIps(v === true)} /> 도메인 IP도 범위에 추가
          </label>
        </div>

        {program && (
          <div className="grid gap-2 rounded-lg border bg-muted/30 p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{program.name || "프로그램"}</span>
              {program.platform && <Badge variant="outline">{program.platform}</Badge>}
            </div>
            {program.policy_summary && <p className="text-muted-foreground">{program.policy_summary}</p>}
            {scope && scope.length > 0 && (
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-muted-foreground">강제 범위:</span>
                {scope.map((s) => (
                  <Badge key={`${s.kind}:${s.value}`} variant="outline" className="font-mono text-[11px]">
                    {s.kind} {s.value}
                  </Badge>
                ))}
              </div>
            )}
            {program.prohibitions?.length > 0 && (
              <div className="grid gap-0.5">
                <span className="text-muted-foreground">금지 규정:</span>
                <ul className="ml-4 list-disc text-muted-foreground">
                  {program.prohibitions.slice(0, 8).map((p, i) => (
                    <li key={i}>{p}</li>
                  ))}
                </ul>
              </div>
            )}
            {warnings.length > 0 && (
              <p className="text-amber-600 dark:text-amber-400">{warnings.join(" · ")}</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
