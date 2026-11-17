"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, BanIcon, RadioTowerIcon, ScanLineIcon, ShieldAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { AssetInterceptRule, InterceptPending, InterceptRule } from "@/lib/types";
import { cn } from "@/lib/utils";

// Blue Team IDS console. Reframes Cardinalize's existing intercept-enforcement
// engine as a host/command intrusion-detection surface — drawing on StayThere-IDS
// (ATT&CK-mapped detection rules, an IOC watchlist, live intrusion alerts and
// conservative auto-response). Read-first monitoring over the real engine; editing
// stays on the existing System → Intercept screens. Uses only existing APIs.

function fmtRel(ts?: string): string {
  if (!ts) return "—";
  const ms = Date.now() - Date.parse(ts);
  if (Number.isNaN(ms)) return "—";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

const ACTION_TONE: Record<string, string> = {
  deny: "border-red-500/30 bg-red-500/10 text-red-400",
  block: "border-red-500/30 bg-red-500/10 text-red-400",
  ask: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  allow: "border-muted text-muted-foreground",
};

const STATUS_TONE: Record<string, string> = {
  pending: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  denied: "border-red-500/30 bg-red-500/10 text-red-400",
  timeout: "border-red-500/30 bg-red-500/10 text-red-400",
  allowed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
};

export default function IdsPage() {
  const t = useTranslations("ids");

  const [rules, setRules] = React.useState<InterceptRule[]>([]);
  const [assetRules, setAssetRules] = React.useState<AssetInterceptRule[]>([]);
  const [alerts, setAlerts] = React.useState<InterceptPending[]>([]);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      const [r, a, p] = await Promise.all([
        api.interceptRules().catch(() => []),
        api.assetInterceptRules().catch(() => []),
        api.interceptPending().catch(() => []),
      ]);
      if (!alive) return;
      setRules(r);
      setAssetRules(a);
      setAlerts(p);
    };
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const enabledRules = rules.filter((r) => r.enabled).length;
  const blockingRules = rules.filter((r) => r.enabled && r.action === "deny").length;
  const watchlist = assetRules.filter((r) => r.enabled);
  const sortedRules = React.useMemo(
    () => [...rules].sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.priority - b.priority),
    [rules],
  );
  const sortedAlerts = React.useMemo(
    () => [...alerts].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)),
    [alerts],
  );

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <RadioTowerIcon className="size-5 text-blue-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">IDS</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/system/intercept">
              {t("manageRules")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
          <Button variant="outline" size="sm" asChild>
            <Link href="/system/intercept/approvals">
              {t("approvals")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
        </div>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Summary ── */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <SummaryStat icon={ScanLineIcon} label={t("summary.rules")} value={`${enabledRules}/${rules.length}`} />
          <SummaryStat icon={BanIcon} label={t("summary.blocking")} value={blockingRules.toLocaleString()} />
          <SummaryStat icon={ShieldAlertIcon} label={t("summary.watchlist")} value={watchlist.length.toLocaleString()} />
          <SummaryStat
            icon={RadioTowerIcon}
            label={t("summary.alerts")}
            value={alerts.length.toLocaleString()}
            tone={alerts.length > 0 ? "text-amber-400" : undefined}
          />
        </div>

        {/* ── Live alerts ── */}
        <Card className="gap-0 overflow-hidden py-0">
          <CardHeader className="flex flex-row items-center justify-between py-5">
            <div>
              <CardTitle className="text-base">{t("alerts.title")}</CardTitle>
              <CardDescription>{t("alerts.desc")}</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link href="/system/intercept/approvals">
                {t("approvals")}
                <ArrowUpRightIcon />
              </Link>
            </Button>
          </CardHeader>
          <div className="divide-y border-t">
            {sortedAlerts.length === 0 ? (
              <div className="py-10 text-center text-sm text-muted-foreground">{t("alerts.empty")}</div>
            ) : (
              sortedAlerts.slice(0, 12).map((a) => (
                <div key={a.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                  <span className={cn("shrink-0 rounded border px-1.5 py-0 text-[10px]", STATUS_TONE[a.status] ?? "")}>
                    {t(`status.${a.status}`)}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{a.tool_name}</div>
                    <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                      {a.agent_name}
                      {a.reason ? ` · ${a.reason}` : ""}
                    </div>
                  </div>
                  {a.decision_source ? (
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {t(`source.${a.decision_source || "unknown"}`)}
                    </Badge>
                  ) : null}
                  <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{fmtRel(a.created_at)}</span>
                </div>
              ))
            )}
          </div>
        </Card>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.4fr_1fr]">
          {/* ── Detection rules ── */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="flex flex-row items-center justify-between py-5">
              <div>
                <CardTitle className="text-base">{t("rules.title")}</CardTitle>
                <CardDescription>{t("rules.desc")}</CardDescription>
              </div>
              <Button variant="ghost" size="sm" asChild>
                <Link href="/system/intercept">
                  <ArrowUpRightIcon />
                </Link>
              </Button>
            </CardHeader>
            <div className="divide-y border-t">
              {sortedRules.length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">{t("rules.empty")}</div>
              ) : (
                sortedRules.slice(0, 20).map((r) => (
                  <div key={r.id} className={cn("flex items-center gap-3 px-5 py-2.5", !r.enabled && "opacity-50")}>
                    <span
                      className={cn(
                        "size-1.5 shrink-0 rounded-full",
                        r.enabled ? "bg-emerald-500" : "bg-muted-foreground/40",
                      )}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm">{r.name}</div>
                      <div className="truncate font-mono text-[10px] text-muted-foreground">
                        {r.match_target}:{r.match_type} · {r.pattern}
                      </div>
                    </div>
                    <span className={cn("shrink-0 rounded border px-1.5 py-0 text-[10px]", ACTION_TONE[r.action] ?? "")}>
                      {t(`action.${r.action}`)}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* ── IOC watchlist ── */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="flex flex-row items-center justify-between py-5">
              <div>
                <CardTitle className="text-base">{t("watchlist.title")}</CardTitle>
                <CardDescription>{t("watchlist.desc")}</CardDescription>
              </div>
              <Button variant="ghost" size="sm" asChild>
                <Link href="/system/intercept/assets">
                  <ArrowUpRightIcon />
                </Link>
              </Button>
            </CardHeader>
            <div className="divide-y border-t">
              {assetRules.length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">{t("watchlist.empty")}</div>
              ) : (
                [...assetRules]
                  .sort((a, b) => Number(b.enabled) - Number(a.enabled))
                  .slice(0, 20)
                  .map((r) => (
                    <div key={r.id} className={cn("flex items-center gap-3 px-5 py-2.5", !r.enabled && "opacity-50")}>
                      <Badge variant="outline" className="shrink-0 text-[10px] uppercase">
                        {r.kind}
                      </Badge>
                      <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={r.pattern}>
                        {r.pattern}
                      </span>
                      <span
                        className={cn(
                          "shrink-0 rounded border px-1.5 py-0 text-[10px]",
                          ACTION_TONE[r.action ?? "block"] ?? "",
                        )}
                      >
                        {t(`action.${r.action ?? "block"}`)}
                      </span>
                    </div>
                  ))
              )}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

function SummaryStat({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: React.ElementType;
  label: string;
  value: string;
  tone?: string;
}) {
  return (
    <div className="flex items-center gap-3 rounded-lg border bg-muted/20 p-3">
      <Icon className="size-4 shrink-0 text-muted-foreground" />
      <div className="min-w-0">
        <p className={cn("text-xl font-semibold tabular-nums", tone)}>{value}</p>
        <p className="truncate text-[11px] text-muted-foreground">{label}</p>
      </div>
    </div>
  );
}
