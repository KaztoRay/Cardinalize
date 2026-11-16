"use client";

import * as React from "react";

import { Loader2Icon, SparklesIcon, TargetIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";

// 대상 사이트 하나로 자동 스코프 도출 + 범위 지정 작업 생성.
export function AutoTaskCard({ onCreated }: { onCreated?: () => void }) {
  const [target, setTarget] = React.useState("");
  const [start, setStart] = React.useState(false);
  const [resolveIps, setResolveIps] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [lastScope, setLastScope] = React.useState<{ kind: string; value: string }[] | null>(null);

  async function run() {
    const t = target.trim();
    if (!t) {
      toast.error("대상 사이트를 입력해 주세요");
      return;
    }
    setBusy(true);
    try {
      const r = await api.autoCreateTask({ target: t, start, resolve_ips: resolveIps });
      setLastScope(r.scope);
      const started = r.started ? " · 시작됨" : "";
      toast.success(`자동 작업 생성: #${r.task.id} (범위 ${r.scope.length}개)${started}`);
      if (r.scope_warnings?.length) toast.message(r.scope_warnings.join("\n"));
      setTarget("");
      onCreated?.();
    } catch (e) {
      toast.error(`자동 작업 생성 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mx-4 lg:mx-6">
      <CardContent className="flex flex-col gap-3 pt-6">
        <div className="grid gap-0.5">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            <SparklesIcon className="size-4" /> 대상으로 자동 작업 생성
          </h3>
          <p className="text-muted-foreground text-xs">
            대상(URL·도메인·IP·CIDR)을 입력하면 범위(scope)를 자동 도출해 바로 작업을 만듭니다. 도메인은 루트
            도메인으로 범위가 잡혀 하위 도메인까지 포함됩니다.
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div className="relative min-w-56 flex-1">
            <TargetIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void run();
              }}
              placeholder="example.com · https://app.example.com · 203.0.113.0/24"
              className="pl-8"
              disabled={busy}
            />
          </div>
          <Button onClick={() => void run()} disabled={busy}>
            {busy ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />} 자동 생성
          </Button>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs">
          <label className="flex items-center gap-1.5">
            <Checkbox checked={start} onCheckedChange={(v) => setStart(v === true)} /> 생성 후 바로 시작
          </label>
          <label className="flex items-center gap-1.5">
            <Checkbox checked={resolveIps} onCheckedChange={(v) => setResolveIps(v === true)} /> 도메인 IP도 범위에
            추가(DNS 해석)
          </label>
          {lastScope && lastScope.length > 0 && (
            <div className="flex flex-wrap items-center gap-1">
              <span className="text-muted-foreground">도출 범위:</span>
              {lastScope.map((s) => (
                <Badge key={`${s.kind}:${s.value}`} variant="outline" className="font-mono text-[11px]">
                  {s.kind} {s.value}
                </Badge>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
