"use client";

import * as React from "react";

import Link from "next/link";

import { GitBranchIcon, Loader2Icon, PlayIcon, SaveIcon, ScanSearchIcon, SettingsIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import type { CardinalizeModelRoles, CodeReviewStatus, LLMProfile } from "@/lib/types";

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

// RoleSelect binds a role to one of the LLM profiles already connected on the LLM
// page — the operator selects, never types an endpoint or key.
function RoleSelect({
  label,
  hint,
  value,
  profiles,
  onChange,
}: {
  label: string;
  hint: string;
  value: number;
  profiles: LLMProfile[];
  onChange: (id: number) => void;
}) {
  return (
    <div className="grid gap-2 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">{label}</Label>
        <span className="text-muted-foreground text-xs">{hint}</span>
      </div>
      <Select value={value > 0 ? String(value) : undefined} onValueChange={(v) => onChange(Number(v))}>
        <SelectTrigger>
          <SelectValue placeholder="연결된 LLM 프로필 선택" />
        </SelectTrigger>
        <SelectContent>
          {profiles.map((p) => (
            <SelectItem key={p.id} value={p.id}>
              {p.name}
              <span className="text-muted-foreground">
                {" "}
                · {p.format}/{p.model}
                {p.is_default ? " · 활성" : ""}
              </span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

// SourceReviewCard runs a GitHub(or local path) source-code vulnerability review
// as part of an operation: the detection model proposes vulnerabilities and the
// verification model adversarially confirms them, and every confirmed/uncertain
// finding is written into the shared 취약점 목록(findings) — the same list engine
// operations fill — so the whole engagement is triaged in one place.
export function SourceReviewCard({ onCreated }: { onCreated?: () => void }) {
  const [roles, setRoles] = React.useState<CardinalizeModelRoles | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [savingRoles, setSavingRoles] = React.useState(false);
  const [showRoles, setShowRoles] = React.useState(false);

  const [source, setSource] = React.useState("");
  const [status, setStatus] = React.useState<CodeReviewStatus | null>(null);
  const prevRunning = React.useRef(false);

  const loadRoles = React.useCallback(async () => {
    try {
      const [r, ps] = await Promise.all([api.modelRoles(), api.llmProfiles()]);
      setProfiles(ps);
      setRoles(r.roles);
    } catch {
      /* ignore */
    }
  }, []);

  const load = React.useCallback(async () => {
    try {
      const s = await api.codeReviewStatus();
      // When a run finishes, refresh the parent (task/finding lists) so the newly
      // persisted source-review findings show up in the 취약점 목록 immediately.
      if (prevRunning.current && !s.running) {
        if (s.persisted && s.persisted > 0) {
          toast.success(`소스리뷰 취약점 ${s.persisted}건을 취약점 목록에 추가했습니다`);
        }
        onCreated?.();
      }
      prevRunning.current = s.running;
      setStatus(s);
    } catch {
      /* ignore */
    }
  }, [onCreated]);

  React.useEffect(() => {
    void loadRoles();
    void load();
    const t = setInterval(() => void load(), 4000);
    return () => clearInterval(t);
  }, [loadRoles, load]);

  async function saveRoles() {
    if (!roles) return;
    if (!roles.detection_profile_id || !roles.verification_profile_id) {
      toast.error("탐지 모델과 검증 모델을 모두 선택해 주세요");
      return;
    }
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
      toast.error("GitHub 저장소 URL 또는 로컬 경로를 입력해 주세요");
      return;
    }
    try {
      await api.runCodeReview(source.trim());
      toast.success("소스 점검을 시작했습니다 — 확정된 취약점은 취약점 목록에 추가됩니다");
      void load();
    } catch (e) {
      toast.error(`점검 시작 실패: ${(e as Error).message}`);
    }
  }

  const res = status?.result;

  return (
    <Card className="mx-4 lg:mx-6">
      <CardContent className="flex flex-col gap-4 pt-6">
        <div className="grid gap-0.5">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            <ScanSearchIcon className="size-4" /> 소스 코드 리뷰로 취약점 탐색
          </h3>
          <p className="text-muted-foreground text-xs">
            GitHub 저장소 URL을 주면 소스를 클론해 탐지 모델이 취약점을 제안하고 검증 모델이 코드 근거로 확정/반증합니다.
            확정·불확실 취약점은 작업에서 발견한 취약점과 함께 <span className="font-medium">취약점 목록</span>에 자동으로
            추가됩니다. 권장 구성: 탐지 Codex(OpenAI) · 검증 Claude.
          </p>
        </div>

        {/* 점검 실행 */}
        <div className="flex flex-wrap items-end gap-2">
          <div className="relative min-w-56 flex-1">
            <GitBranchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={source}
              onChange={(e) => setSource(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void run();
              }}
              placeholder="https://github.com/org/repo.git  ·  /path/to/decompiled-apk"
              className="pl-8"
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

        {/* 모델 역할 (접이식) */}
        <div className="grid gap-2">
          <button
            type="button"
            className="flex w-fit items-center gap-1.5 text-muted-foreground text-xs underline underline-offset-2"
            onClick={() => setShowRoles((v) => !v)}
          >
            <SettingsIcon className="size-3.5" /> {showRoles ? "모델 역할 설정 닫기" : "탐지·검증 모델 설정"}
          </button>
          {showRoles && roles && (
            <div className="grid gap-2">
              {profiles.length === 0 ? (
                <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
                  연결된 LLM 프로필이 없습니다. 먼저{" "}
                  <Link href="/system/llm" className="underline underline-offset-2">
                    LLM 설정
                  </Link>
                  에서 모델을 연결해 주세요.
                </div>
              ) : (
                <>
                  <RoleSelect
                    label="탐지 모델 (Detection)"
                    hint="취약점을 제안합니다. 권장: Codex(OpenAI) 프로필."
                    value={roles.detection_profile_id}
                    profiles={profiles}
                    onChange={(id) => setRoles({ ...roles, detection_profile_id: id })}
                  />
                  <RoleSelect
                    label="검증 모델 (Verification)"
                    hint="제안된 취약점을 코드 근거로 확정/반증합니다. 권장: Claude 프로필."
                    value={roles.verification_profile_id}
                    profiles={profiles}
                    onChange={(id) => setRoles({ ...roles, verification_profile_id: id })}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    className="w-fit"
                    onClick={() => void saveRoles()}
                    disabled={savingRoles}
                  >
                    {savingRoles ? <Loader2Icon className="animate-spin" /> : <SaveIcon />} 모델 역할 저장
                  </Button>
                </>
              )}
            </div>
          )}
        </div>

        {/* 결과 요약 */}
        {res && (
          <div className="grid gap-3 border-t pt-3">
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
              {status?.persisted != null && status.persisted > 0 && (
                <Badge variant="outline" className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400">
                  취약점 목록 추가 {status.persisted}
                </Badge>
              )}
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
      </CardContent>
    </Card>
  );
}
