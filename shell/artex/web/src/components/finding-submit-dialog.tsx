"use client";

import * as React from "react";

import { ExternalLinkIcon, Loader2Icon, SendIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { DupRiskResult, Finding, HackerOneScope, LLMProfile, SubmissionDraft } from "@/lib/types";

type Platform = "hackerone" | "bugcrowd" | "intigriti" | "kisa";

// FindingSubmitDialog drives the bug-bounty submission flow for one finding:
// 1) pick a platform + program handle + LLM profile, 2) regenerate the submission
// report and PoC with that model, 3) review/edit, 4) submit directly to the
// platform's API (HackerOne) or copy for manual submission (Bugcrowd — no researcher
// submission API). HackerOne credentials are saved write-only here when missing.
export function FindingSubmitDialog({
  finding,
  open,
  onOpenChange,
  onSubmitted,
}: {
  finding: Finding;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  // 제출/종결 후 상위에서 취약점을 다시 로드하도록 알림(상태가 해결됨으로 바뀜).
  onSubmitted?: () => void;
}) {
  // 소스리뷰(오픈소스) 발견은 소프트웨어 취약점이라 KISA 신고포상제가 기본 대상.
  const [platform, setPlatform] = React.useState<Platform>(
    finding.worker === "source-review" ? "kisa" : "hackerone",
  );
  const [handle, setHandle] = React.useState("");
  const [scopes, setScopes] = React.useState<HackerOneScope[]>([]);
  const [scopeId, setScopeId] = React.useState<number>(0);
  const [dup, setDup] = React.useState<DupRiskResult | null>(null);
  const [dupBusy, setDupBusy] = React.useState(false);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profileId, setProfileId] = React.useState<number>(0);

  const [h1Configured, setH1Configured] = React.useState(false);
  const [h1User, setH1User] = React.useState("");
  const [h1Token, setH1Token] = React.useState("");
  const [showCreds, setShowCreds] = React.useState(false);
  const [credBusy, setCredBusy] = React.useState(false);

  const [draft, setDraft] = React.useState<SubmissionDraft | null>(null);
  const [composing, setComposing] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [result, setResult] = React.useState<{ url?: string; manual?: string; submitUrl?: string } | null>(null);
  const [agentPrompt, setAgentPrompt] = React.useState("");
  const [handoffBusy, setHandoffBusy] = React.useState(false);

  const isHackerOne = platform === "hackerone";

  React.useEffect(() => {
    if (!open) return;
    void (async () => {
      try {
        const [creds, ps] = await Promise.all([api.submitCredsStatus(), api.llmProfiles()]);
        setH1Configured(creds.hackerone_configured);
        setH1User(creds.hackerone_username || "");
        setShowCreds(!creds.hackerone_configured);
        setProfiles(ps);
        const active = ps.find((p) => p.is_default);
        setProfileId(active ? Number(active.id) : ps[0] ? Number(ps[0].id) : 0);
      } catch {
        /* ignore */
      }
    })();
    api
      .getDupRisk(finding.id)
      .then((d) => setDup(d.assessed ? d : null))
      .catch(() => setDup(null));
  }, [open, finding.id]);

  async function assessDup() {
    setDupBusy(true);
    try {
      const d = await api.assessDupRisk(finding.id);
      setDup(d);
    } catch (e) {
      toast.error(`중복 위험 평가 실패: ${(e as Error).message}`);
    } finally {
      setDupBusy(false);
    }
  }

  // HackerOne 프로그램의 제출 가능 자산을 불러온다(자산 필수 프로그램용). 핸들 입력 디바운스.
  React.useEffect(() => {
    if (!open || !isHackerOne || !handle.trim()) {
      setScopes([]);
      setScopeId(0);
      return;
    }
    const h = handle.trim();
    const t = setTimeout(() => {
      api
        .hackerOneScopes(h)
        .then((sc) => {
          setScopes(sc);
          setScopeId(0);
        })
        .catch(() => setScopes([]));
    }, 500);
    return () => clearTimeout(t);
  }, [open, isHackerOne, handle]);

  async function saveCreds() {
    setCredBusy(true);
    try {
      const r = await api.setSubmitCreds({ hackerone_username: h1User.trim(), hackerone_token: h1Token.trim() });
      setH1Configured(r.hackerone_configured);
      setH1Token("");
      toast.success("HackerOne API 자격증명을 저장했습니다");
      if (r.hackerone_configured) setShowCreds(false);
    } catch (e) {
      toast.error(`저장 실패: ${(e as Error).message}`);
    } finally {
      setCredBusy(false);
    }
  }

  async function compose() {
    setComposing(true);
    setResult(null);
    try {
      const d = await api.composeSubmission(finding.id, profileId || undefined, platform);
      setDraft(d);
      toast.success("제출 레포트와 PoC를 재생성했습니다");
    } catch (e) {
      toast.error(`생성 실패: ${(e as Error).message}`);
    } finally {
      setComposing(false);
    }
  }

  const [closeBusy, setCloseBusy] = React.useState(false);
  async function closeManual() {
    setCloseBusy(true);
    try {
      await api.closeSubmittedFinding(finding.id, platform, handle.trim());
      toast.success("제출 완료로 종결(해결됨) 처리했습니다");
      onSubmitted?.();
      onOpenChange(false);
    } catch (e) {
      toast.error(`종결 처리 실패: ${(e as Error).message}`);
    } finally {
      setCloseBusy(false);
    }
  }

  async function buildHandoff() {
    if (!draft) return;
    setHandoffBusy(true);
    try {
      const r = await api.submissionHandoff(finding.id, {
        platform,
        handle: handle.trim(),
        title: draft.title,
        severity_rating: draft.severity_rating,
        impact: draft.impact,
        vulnerability_information: draft.vulnerability_information,
        poc: draft.poc,
      });
      setAgentPrompt(r.agent_prompt);
      if (r.submit_url) setResult({ manual: "아래 브리프를 외부 Claude Code/Codex CLI에 붙여넣어 폼을 채우세요.", submitUrl: r.submit_url });
      toast.success("에이전트 핸드오프 브리프를 생성했습니다");
    } catch (e) {
      toast.error(`브리프 생성 실패: ${(e as Error).message}`);
    } finally {
      setHandoffBusy(false);
    }
  }

  async function submit() {
    if (!draft) return;
    if (isHackerOne && !h1Configured) {
      toast.error("먼저 HackerOne API 자격증명을 저장해 주세요");
      setShowCreds(true);
      return;
    }
    if (isHackerOne && !handle.trim()) {
      toast.error("HackerOne 프로그램 핸들(team_handle)을 입력해 주세요");
      return;
    }
    setSubmitting(true);
    try {
      const r = await api.submitFinding(finding.id, {
        platform,
        handle: handle.trim(),
        title: draft.title,
        severity_rating: draft.severity_rating,
        impact: draft.impact,
        vulnerability_information: draft.vulnerability_information,
        structured_scope_id: scopeId || undefined,
      });
      if (r.ok && r.report_url) {
        setResult({ url: r.report_url });
        toast.success("제출 완료 — 취약점을 종결(해결됨) 처리했습니다");
        onSubmitted?.();
      } else if (r.manual) {
        setResult({ manual: r.message, submitUrl: r.submit_url });
        toast.message(r.message ?? "수동 제출이 필요합니다");
      }
    } catch (e) {
      toast.error(`제출 실패: ${(e as Error).message}`);
    } finally {
      setSubmitting(false);
    }
  }

  const bundleText = draft
    ? `# ${draft.title}\n\n심각도: ${draft.severity_rating}\n\n## 영향\n${draft.impact}\n\n${draft.vulnerability_information}`
    : "";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>버그바운티 제출</DialogTitle>
          <DialogDescription>
            선택한 모델로 제출 레포트와 PoC를 재생성해 제출합니다. HackerOne은 API로 바로 제출되고, Bugcrowd ·
            Intigriti · KISA 신고포상제는 연구자 제출 API가 없어 생성된 내용을 복사해 제출 페이지에서 직접 제출합니다.
            오픈소스/소프트웨어 취약점은 KISA 신고포상제가 적합합니다.
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-4">
          {/* 플랫폼 · 핸들 · 모델 */}
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="grid gap-1.5">
              <Label className="text-xs">플랫폼</Label>
              <Select value={platform} onValueChange={(v) => setPlatform(v as Platform)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="hackerone">HackerOne (API 제출)</SelectItem>
                  <SelectItem value="bugcrowd">Bugcrowd (수동)</SelectItem>
                  <SelectItem value="intigriti">Intigriti (수동)</SelectItem>
                  <SelectItem value="kisa">KISA 신고포상제 (수동)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">프로그램 핸들</Label>
              <Input
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                disabled={platform === "kisa"}
                placeholder={
                  platform === "hackerone"
                    ? "team_handle (예: security)"
                    : platform === "kisa"
                      ? "KISA는 불필요"
                      : "프로그램 식별자"
                }
              />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">생성 모델</Label>
              <Select value={profileId ? String(profileId) : undefined} onValueChange={(v) => setProfileId(Number(v))}>
                <SelectTrigger>
                  <SelectValue placeholder="LLM 프로필" />
                </SelectTrigger>
                <SelectContent>
                  {profiles.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.name} · {p.format}/{p.model}
                      {p.is_default ? " · 활성" : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* KISA 안내: 소프트웨어 취약점 전용 */}
          {platform === "kisa" && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs leading-relaxed">
              KISA 신고포상제는 <span className="font-medium">최신 버전 소프트웨어의 신규 취약점</span>만 대상입니다(운영 중
              웹사이트·서비스 취약점은 제외). 오픈소스/소프트웨어 취약점 신고에 적합하며, 개인정보를 포함하지 말고 제조사
              패치 후 90일간 외부 공개를 금지합니다. API가 없어 생성된 내용을 복사해 KNVD 포털에서 직접 제출합니다.
            </div>
          )}

          {/* HackerOne 자격증명 (write-only) */}
          {isHackerOne && (
            <div className="grid gap-2 rounded-lg border p-3">
              <button
                type="button"
                className="flex w-fit items-center gap-2 text-xs underline underline-offset-2"
                onClick={() => setShowCreds((v) => !v)}
              >
                HackerOne API 자격증명
                <Badge variant="outline" className={h1Configured ? "border-emerald-500/50 text-emerald-600" : ""}>
                  {h1Configured ? "설정됨" : "미설정"}
                </Badge>
              </button>
              {showCreds && (
                <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                  <div className="grid gap-1">
                    <Label className="text-[11px]">API username (HackerOne 사용자명)</Label>
                    <Input value={h1User} onChange={(e) => setH1User(e.target.value)} placeholder="HackerOne 계정 사용자명" />
                  </div>
                  <div className="grid gap-1">
                    <Label className="text-[11px]">API token</Label>
                    <Input
                      type="password"
                      value={h1Token}
                      onChange={(e) => setH1Token(e.target.value)}
                      placeholder={h1Configured ? "변경할 때만 입력" : "API token"}
                    />
                  </div>
                  <Button size="sm" variant="outline" disabled={credBusy} onClick={() => void saveCreds()}>
                    {credBusy ? <Loader2Icon className="animate-spin" /> : null} 저장
                  </Button>
                </div>
              )}
              <p className="text-[11px] text-muted-foreground">
                username = HackerOne 계정 사용자명(개인 Hacker 토큰은 별도 identifier 없음). token =
                hackerone.com/settings/api_token/edit 에서 "Generate API token"으로 발급한 값(한 번만 표시). 토큰은
                저장만 되고 다시 표시되지 않습니다.
              </p>
            </div>
          )}

          {/* 대상 자산(structured scope) — 자산 지정이 필수인 프로그램(예: WordPress)용 */}
          {isHackerOne && scopes.length > 0 && (
            <div className="grid gap-1.5">
              <Label className="text-xs">대상 자산 (scope)</Label>
              <Select value={scopeId ? String(scopeId) : undefined} onValueChange={(v) => setScopeId(Number(v))}>
                <SelectTrigger>
                  <SelectValue placeholder="이 취약점이 해당하는 자산 선택" />
                </SelectTrigger>
                <SelectContent>
                  {scopes
                    .filter((sc) => sc.eligible)
                    .map((sc) => (
                      <SelectItem key={sc.id} value={String(sc.id)}>
                        {sc.identifier}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              <span className="text-[11px] text-muted-foreground">
                일부 프로그램은 제출 시 대상 자산이 필수입니다("Asset can't be blank").
              </span>
            </div>
          )}

          {/* 중복(duplicate) 위험도 — 제출 전에 이미 신고됐을 확률을 점검 */}
          <div className="grid gap-2 rounded-lg border p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-medium text-sm">중복 위험도</span>
                {dup?.risk ? (
                  <Badge
                    variant="outline"
                    className={
                      dup.risk === "high"
                        ? "border-destructive/50 text-destructive"
                        : dup.risk === "medium"
                          ? "border-amber-500/50 text-amber-600 dark:text-amber-400"
                          : "border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
                    }
                  >
                    {dup.risk === "high" ? "높음" : dup.risk === "medium" ? "중간" : "낮음"}
                    {typeof dup.score === "number" ? ` · ${dup.score}` : ""}
                  </Badge>
                ) : (
                  <span className="text-muted-foreground text-xs">미평가</span>
                )}
              </div>
              <Button size="sm" variant="outline" onClick={() => void assessDup()} disabled={dupBusy}>
                {dupBusy ? <Loader2Icon className="animate-spin" /> : null}
                {dup?.assessed ? "다시 평가" : "중복 위험 평가"}
              </Button>
            </div>
            {dup?.risk === "high" && (
              <p className="text-destructive text-xs">
                ⚠ 이미 신고됐을 확률이 높습니다 — 제출 시 duplicate로 거절될 수 있습니다. 아래 신규성 팁을 반영하거나 다른
                발견을 우선하세요.
              </p>
            )}
            {dup?.reasons && dup.reasons.length > 0 && (
              <div className="text-xs">
                <span className="text-muted-foreground">근거:</span>
                <ul className="ml-4 list-disc text-muted-foreground">
                  {dup.reasons.slice(0, 5).map((x, i) => (
                    <li key={i}>{x}</li>
                  ))}
                </ul>
              </div>
            )}
            {dup?.novelty_tips && dup.novelty_tips.length > 0 && (
              <div className="text-xs">
                <span className="text-muted-foreground">신규성 팁:</span>
                <ul className="ml-4 list-disc text-muted-foreground">
                  {dup.novelty_tips.slice(0, 5).map((x, i) => (
                    <li key={i}>{x}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* 생성 */}
          <Button onClick={() => void compose()} disabled={composing} className="w-fit">
            {composing ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
            {composing ? "생성 중…" : "제출 레포트·PoC 재생성"}
          </Button>

          {/* 초안 검토·수정 */}
          {draft && (
            <div className="grid gap-3 border-t pt-3">
              <div className="grid gap-1.5">
                <Label className="text-xs">제목</Label>
                <Input value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
              </div>
              <div className="grid gap-1.5 sm:max-w-40">
                <Label className="text-xs">심각도</Label>
                <Select
                  value={draft.severity_rating}
                  onValueChange={(v) => setDraft({ ...draft, severity_rating: v as SubmissionDraft["severity_rating"] })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(["none", "low", "medium", "high", "critical"] as const).map((sv) => (
                      <SelectItem key={sv} value={sv}>
                        {sv}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">영향(impact)</Label>
                <Textarea
                  value={draft.impact}
                  onChange={(e) => setDraft({ ...draft, impact: e.target.value })}
                  className="min-h-16"
                />
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">신고 본문 (재현 절차 · PoC 포함)</Label>
                <Textarea
                  value={draft.vulnerability_information}
                  onChange={(e) => setDraft({ ...draft, vulnerability_information: e.target.value })}
                  className="min-h-48 font-mono text-xs"
                />
              </div>
            </div>
          )}

          {/* 에이전트 핸드오프 (수동 플랫폼: Bugcrowd/Intigriti/KISA) */}
          {draft && !isHackerOne && (
            <div className="grid gap-2 border-t pt-3">
              <Button
                variant="outline"
                size="sm"
                className="w-fit"
                onClick={() => void buildHandoff()}
                disabled={handoffBusy}
              >
                {handoffBusy ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
                에이전트 핸드오프 브리프 생성
              </Button>
              <p className="text-[11px] text-muted-foreground">
                외부 Claude Code/Codex CLI(브라우저)나 인앱 브라우저가 제출 폼을 대신 채우도록 프롬프트를 만듭니다.
                로그인·CAPTCHA·최종 제출 클릭은 직접 하세요.
              </p>
              {agentPrompt && (
                <div className="grid gap-1.5">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">에이전트 프롬프트</Label>
                    <CopyButton text={agentPrompt} successMessage="브리프를 복사했습니다" label="복사" />
                  </div>
                  <Textarea value={agentPrompt} readOnly className="min-h-40 font-mono text-xs" />
                </div>
              )}
            </div>
          )}

          {/* 결과 */}
          {result?.url && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm">
              <span>제출 완료:</span>
              <a
                href={result.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-primary hover:underline"
              >
                {result.url} <ExternalLinkIcon className="size-3" />
              </a>
            </div>
          )}
          {result?.manual && (
            <div className="grid gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
              <p>{result.manual}</p>
              {result.submitUrl ? (
                <a
                  href={result.submitUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex w-fit items-center gap-1 text-primary hover:underline"
                >
                  제출 페이지 열기 <ExternalLinkIcon className="size-3" />
                </a>
              ) : null}
            </div>
          )}
        </div>

        <DialogFooter className="flex-wrap gap-2">
          {draft && <CopyButton text={bundleText} successMessage="제출 내용을 복사했습니다" variant="outline" label="복사" />}
          {!isHackerOne && draft && (
            <Button variant="outline" onClick={() => void closeManual()} disabled={closeBusy}>
              {closeBusy ? <Loader2Icon className="animate-spin" /> : null}
              제출 완료(종결)
            </Button>
          )}
          <Button onClick={() => void submit()} disabled={submitting || !draft || (isHackerOne && !h1Configured)}>
            {submitting ? <Loader2Icon className="animate-spin" /> : <SendIcon />}
            {isHackerOne ? "HackerOne에 제출" : "수동 제출 준비(페이지 열기)"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
