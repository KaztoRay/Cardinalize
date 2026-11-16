"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  ExternalLinkIcon,
  Loader2Icon,
  LogInIcon,
  LogOutIcon,
  RefreshCwIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { api } from "@/lib/api";
import type { SubscriptionStatus } from "@/lib/types";

type Provider = "claude" | "chatgpt";

const LABEL: Record<Provider, string> = {
  claude: "Claude (claude.ai)",
  chatgpt: "ChatGPT (chatgpt.com)",
};

// 원격 구성(브라우저=내 PC, 게이트웨이=서버)에서는 localhost 콜백이 닿지 않으므로
// 항상 수동 붙여넣기 플로우를 쓴다: 인가 후 주소창의 전체 URL(또는 code#state)을 붙여넣는다.
const HINT: Record<Provider, string> = {
  claude: "인가 후 표시되는 코드(code#state)를 붙여넣어 주세요.",
  chatgpt:
    "인가 후 주소창의 전체 URL을 복사해 붙여넣어 주세요(페이지가 열리지 않아도 정상입니다).",
};

export function SubscriptionPanel({ onApplied }: { onApplied?: () => void }) {
  const [status, setStatus] = React.useState<SubscriptionStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [gatewayDown, setGatewayDown] = React.useState(false);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    try {
      setStatus(await api.subscriptionStatus());
      setGatewayDown(false);
    } catch (e) {
      setGatewayDown(true);
      setStatus(null);
      void e;
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-0.5">
          <h2 className="font-semibold text-lg tracking-tight">구독 로그인</h2>
          <p className="text-muted-foreground text-sm">
            API 키 대신 Claude.ai / ChatGPT 구독에 브라우저로 로그인해 추론을 사용합니다. 토큰은
            로컬 게이트웨이(127.0.0.1)에만 저장되며, 선택한 모델로 LLM 프로필을 자동 생성합니다.
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void refresh()} disabled={loading}>
          {loading ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />} 새로고침
        </Button>
      </div>

      {gatewayDown && (
        <div className="rounded-lg border border-amber-500/50 bg-amber-500/5 p-3 text-amber-700 text-sm dark:text-amber-400">
          Cardinalize 게이트웨이에 연결할 수 없습니다. 서버에서{" "}
          <code className="rounded bg-muted px-1 py-0.5 text-xs">python -m cardinalize.gateway serve</code>{" "}
          를 실행한 뒤 새로고침해 주세요.
        </div>
      )}

      <div className="rounded-lg border border-dashed p-3 text-muted-foreground text-xs leading-relaxed">
        ⚠️ 구독을 통한 자동화 추론은 Anthropic/OpenAI의 공식 지원 방식이 아니며, 각 서비스 약관에
        위배될 수 있습니다. 계약성 업무에는 API 키 사용을 권장합니다.
      </div>

      {(["claude", "chatgpt"] as Provider[]).map((p) => (
        <React.Fragment key={p}>
          <Separator />
          <ProviderCard
            provider={p}
            status={status}
            onChanged={refresh}
            onApplied={onApplied}
          />
        </React.Fragment>
      ))}
    </div>
  );
}

function ProviderCard({
  provider,
  status,
  onChanged,
  onApplied,
}: {
  provider: Provider;
  status: SubscriptionStatus | null;
  onChanged: () => void;
  onApplied?: () => void;
}) {
  const state = status?.providers[provider];
  const models = status?.models[provider] ?? [];
  const endpoint = status?.endpoints[provider];
  const authed = !!state?.authenticated;

  const [loginId, setLoginId] = React.useState<string | null>(null);
  const [authUrl, setAuthUrl] = React.useState<string | null>(null);
  const [code, setCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const [model, setModel] = React.useState("");
  React.useEffect(() => {
    if (!model && models.length > 0) setModel(models[0]);
  }, [models, model]);

  async function startLogin() {
    setBusy(true);
    try {
      const r = await api.startSubscriptionLogin(provider);
      setLoginId(r.login_id);
      setAuthUrl(r.authorize_url);
      if (typeof window !== "undefined") window.open(r.authorize_url, "_blank", "noopener");
    } catch (e) {
      toast.error(`로그인 시작 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function completeLogin() {
    if (!loginId || !code.trim()) return;
    setBusy(true);
    try {
      await api.completeSubscriptionLogin(provider, loginId, code.trim());
      toast.success(`${LABEL[provider]} 로그인 완료`);
      setLoginId(null);
      setAuthUrl(null);
      setCode("");
      onChanged();
    } catch (e) {
      toast.error(`로그인 완료 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    try {
      await api.logoutSubscription(provider);
      toast.success(`${LABEL[provider]} 로그아웃`);
      onChanged();
    } catch (e) {
      toast.error(`로그아웃 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function createProfile() {
    if (!endpoint || !model.trim()) {
      toast.error("모델을 입력해 주세요.");
      return;
    }
    setBusy(true);
    try {
      const { id } = await api.saveLLMProfile({
        name: `${LABEL[provider]} 구독`,
        format: endpoint.format, // anthropic | openai-responses
        base_url: endpoint.base_url, // 게이트웨이 마운트(127.0.0.1)
        model: model.trim(),
        api_key: "cardinalize-gateway-oauth", // 게이트웨이가 OAuth 토큰으로 치환(자리표시자)
        streaming: true,
      });
      await api.activateLLMProfile(String(id));
      toast.success(`LLM 프로필 생성·활성화 완료: ${LABEL[provider]} 구독 (${model.trim()})`);
      onApplied?.();
    } catch (e) {
      toast.error(`프로필 생성 실패: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-medium text-sm">{LABEL[provider]}</span>
          {authed ? (
            <Badge
              variant="outline"
              className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
            >
              <CheckCircle2Icon className="mr-1 size-3" /> 로그인됨
            </Badge>
          ) : (
            <Badge variant="outline" className="border-muted-foreground/40 text-muted-foreground">
              미로그인
            </Badge>
          )}
          {endpoint && (
            <span className="text-muted-foreground text-xs">
              {endpoint.format} · {endpoint.base_url}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {authed ? (
            <Button size="sm" variant="outline" onClick={() => void logout()} disabled={busy}>
              <LogOutIcon /> 로그아웃
            </Button>
          ) : (
            <Button size="sm" variant="outline" onClick={() => void startLogin()} disabled={busy || !status}>
              <LogInIcon /> 브라우저로 로그인
            </Button>
          )}
        </div>
      </div>

      {!authed && authUrl && (
        <div className="grid gap-2 rounded-lg border p-3">
          <p className="text-muted-foreground text-xs">{HINT[provider]}</p>
          <a
            href={authUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-primary text-xs hover:underline"
          >
            <ExternalLinkIcon className="size-3" /> 인가 페이지 다시 열기
          </a>
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid flex-1 gap-1">
              <Label className="text-xs" htmlFor={`code-${provider}`}>
                코드 / 리다이렉트 URL
              </Label>
              <Input
                id={`code-${provider}`}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder={provider === "claude" ? "code#state" : "https://…?code=…&state=…"}
              />
            </div>
            <Button size="sm" onClick={() => void completeLogin()} disabled={busy || !code.trim()}>
              {busy ? <Loader2Icon className="animate-spin" /> : null} 완료
            </Button>
          </div>
        </div>
      )}

      {authed && (
        <div className="grid gap-2 rounded-lg border p-3">
          <Label className="text-xs">모델 선택</Label>
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid flex-1 gap-1">
              <Input
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="모델 이름"
              />
            </div>
            <Button size="sm" onClick={() => void createProfile()} disabled={busy || !model.trim()}>
              {busy ? <Loader2Icon className="animate-spin" /> : null} 이 구독으로 LLM 프로필 생성·활성화
            </Button>
          </div>
          {models.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {models.map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setModel(m)}
                  className={`rounded-full border px-2 py-0.5 text-xs transition-colors ${
                    model === m
                      ? "border-primary bg-primary/10 text-primary"
                      : "border-muted-foreground/30 text-muted-foreground hover:border-primary/50"
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          )}
          <p className="text-muted-foreground text-xs">
            프로필 포맷 <code className="rounded bg-muted px-1">{endpoint?.format}</code>, BaseURL{" "}
            <code className="rounded bg-muted px-1">{endpoint?.base_url}</code> 로 생성됩니다.
          </p>
        </div>
      )}
    </div>
  );
}
