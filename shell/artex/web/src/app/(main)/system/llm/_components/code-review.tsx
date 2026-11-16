"use client";

import * as React from "react";

import { CodeIcon, Loader2Icon, PlayIcon, RotateCcwIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/lib/api";
import type { CardinalizeModelRoles, CardinalizeModelSpec, CodeReviewStatus } from "@/lib/types";

const FORMATS = ["anthropic", "openai-responses", "openai"];

function statusTone(s: string): string {
  switch (s) {
    case "confirmed":
      return "border-emerald-500/50 text-emerald-600 dark:text-emerald-400";
    case "refuted":
      return "border-destructive/50 text-destructive";
    case "uncertain":
      return "border-amber-500/50 text-amber-600 dark:text-amber-400";
    default:
      return "border-muted-foreground/40 text-muted-foreground";
  }
}

function ModelRow({
  label,
  hint,
  spec,
  onChange,
}: {
  label: string;
  hint: string;
  spec: CardinalizeModelSpec;
  onChange: (s: CardinalizeModelSpec) => void;
}) {
  return (
    <div className="grid gap-2 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">{label}</Label>
        <span className="text-muted-foreground text-xs">{hint}</span>
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        <div className="grid gap-1">
          <Label className="text-xs">포맷</Label>
          <Select value={spec.format} onValueChange={(v) => onChange({ ...spec, format: v })}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {FORMATS.map((f) => (
                <SelectItem key={f} value={f}>
                  {f}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1">
          <Label className="text-xs">모델</Label>
          <Input value={spec.model} onChange={(e) => onChange({ ...spec, model: e.target.value })} placeholder="gpt-5.4-codex" />
        </div>
        <div className="grid gap-1">
          <Label className="text-xs">Base URL</Label>
          <Input value={spec.base_url} onChange={(e) => onChange({ ...spec, base_url: e.target.value })} placeholder="http://127.0.0.1:8799/chatgpt" />
        </div>
        <div className="grid gap-1">
          <Label className="text-xs">API Key (게이트웨이 경유 시 자리표시자)</Label>
          <Input value={spec.api_key} onChange={(e) => onChange({ ...spec, api_key: e.target.value })} placeholder="cardinalize-gateway-oauth" />
        </div>
      </div>
    </div>
  );
}

export function CodeReviewPanel() {
  const [roles, setRoles] = React.useState<CardinalizeModelRoles | null>(null);
  const [def, setDef] = React.useState<CardinalizeModelRoles | null>(null);
  const [savingRoles, setSavingRoles] = React.useState(false);

  const [source, setSource] = React.useState("");
  const [status, setStatus] = React.useState<CodeReviewStatus | null>(null);

  React.useEffect(() => {
    void api
      .modelRoles()
      .then((r) => {
        setRoles(r.roles);
        setDef(r.default);
      })
      .catch(() => {});
    void load();
    const t = setInterval(() => void load(), 4000);
    return () => clearInterval(t);
  }, []);

  const load = React.useCallback(async () => {
    try {
      setStatus(await api.codeReviewStatus());
    } catch {
      /* ignore */
    }
  }, []);

  async function saveRoles() {
    if (!roles) return;
    setSavingRoles(true);
    try {
      await api.setModelRoles(roles);
      toast.success("모델 역할을 저장했습니다");
    } catch (e) {
      toast.error(`저장 실패: ${(e as Error).message}`);
    } finally {
      setSavingRoles(false);
    }
  }

  async function run() {
    if (!source.trim()) {
      toast.error("저장소 URL 또는 로컬 경로를 입력해 주세요");
      return;
    }
    try {
      await api.runCodeReview(source.trim());
      toast.success("소스 점검을 시작했습니다");
      void load();
    } catch (e) {
      toast.error(`점검 시작 실패: ${(e as Error).message}`);
    }
  }

  const res = status?.result;

  return (
    <div className="flex flex-col gap-5">
      <div className="grid gap-0.5">
        <h2 className="flex items-center gap-2 font-semibold text-lg tracking-tight">
          <CodeIcon className="size-4" /> 소스 코드 취약점 점검
        </h2>
        <p className="text-muted-foreground text-sm">
          오픈소스 저장소 URL(자동 클론) 또는 로컬 경로(디컴파일된 APK·펌웨어 소스)를 주면, 탐지 모델이
          취약점을 제안하고 검증 모델이 코드 근거로 확정/반증합니다.
        </p>
      </div>

      {/* 모델 역할 */}
      {roles && (
        <div className="grid gap-2">
          <div className="flex items-center justify-between">
            <h3 className="font-medium text-sm">모델 역할</h3>
            <div className="flex gap-2">
              {def && (
                <Button size="sm" variant="ghost" onClick={() => setRoles(def)}>
                  <RotateCcwIcon /> 기본값(Codex·Claude)
                </Button>
              )}
              <Button size="sm" variant="outline" onClick={() => void saveRoles()} disabled={savingRoles}>
                {savingRoles ? <Loader2Icon className="animate-spin" /> : <SaveIcon />} 저장
              </Button>
            </div>
          </div>
          <ModelRow
            label="탐지 모델 (Detection)"
            hint="취약점을 제안합니다. 권장: Codex(OpenAI)."
            spec={roles.detection}
            onChange={(s) => setRoles({ ...roles, detection: s })}
          />
          <ModelRow
            label="검증 모델 (Verification)"
            hint="제안된 취약점을 코드 근거로 확정/반증합니다. 권장: Claude."
            spec={roles.verification}
            onChange={(s) => setRoles({ ...roles, verification: s })}
          />
        </div>
      )}

      {/* 점검 실행 */}
      <div className="grid gap-2">
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid min-w-64 flex-1 gap-1">
            <Label className="text-xs">저장소 URL 또는 로컬 경로</Label>
            <Input
              value={source}
              onChange={(e) => setSource(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void run();
              }}
              placeholder="https://github.com/org/repo.git  ·  /path/to/decompiled-apk"
              disabled={status?.running}
            />
          </div>
          <Button onClick={() => void run()} disabled={status?.running}>
            {status?.running ? <Loader2Icon className="animate-spin" /> : <PlayIcon />} 점검 실행
          </Button>
        </div>
        {status?.running && (
          <Badge variant="outline" className="w-fit border-sky-500/50 text-sky-600 dark:text-sky-400">
            <Loader2Icon className="mr-1 size-3 animate-spin" /> 점검 중: {status.source}
          </Badge>
        )}
        {status?.last_error ? (
          <p className="text-amber-600 text-xs dark:text-amber-400">오류: {status.last_error.slice(0, 200)}</p>
        ) : null}
      </div>

      {/* 결과 */}
      {res && (
        <div className="grid gap-3">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span className="text-muted-foreground">파일 {res.files_scanned}개 점검</span>
            <Badge variant="outline" className={statusTone("confirmed")}>
              확정 {res.confirmed}
            </Badge>
            <Badge variant="outline" className={statusTone("uncertain")}>
              불확실 {res.uncertain}
            </Badge>
            <Badge variant="outline" className={statusTone("refuted")}>
              반증 {res.refuted}
            </Badge>
          </div>
          {res.findings.length > 0 ? (
            <div className="overflow-hidden rounded-lg border">
              <table className="w-full text-sm">
                <thead className="bg-muted/40 text-muted-foreground text-xs">
                  <tr>
                    <th className="px-3 py-2 text-left font-medium">위치</th>
                    <th className="px-3 py-2 text-left font-medium">클래스</th>
                    <th className="px-3 py-2 text-left font-medium">심각도</th>
                    <th className="px-3 py-2 text-left font-medium">판정</th>
                    <th className="px-3 py-2 text-left font-medium">제목</th>
                  </tr>
                </thead>
                <tbody>
                  {res.findings.map((f, i) => (
                    <tr key={`${f.file}:${f.line}:${i}`} className="border-t align-top">
                      <td className="px-3 py-2 font-mono text-[11px]">
                        {f.file}:{f.line}
                      </td>
                      <td className="px-3 py-2">
                        {f.vuln_class}
                        {f.cwe ? <span className="text-muted-foreground"> ({f.cwe})</span> : null}
                      </td>
                      <td className="px-3 py-2">{f.severity}</td>
                      <td className="px-3 py-2">
                        <Badge variant="outline" className={statusTone(f.status)}>
                          {f.status}
                        </Badge>
                      </td>
                      <td className="px-3 py-2">
                        <div>{f.title}</div>
                        {f.verifier_note ? (
                          <div className="mt-0.5 text-muted-foreground text-[11px]">↳ {f.verifier_note}</div>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
              취약점이 발견되지 않았습니다.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
