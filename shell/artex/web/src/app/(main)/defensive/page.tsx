"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  DatabaseIcon,
  FingerprintIcon,
  PlugIcon,
  RadarIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  ShieldIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import { huntingApi } from "@/lib/hunting-api";
import { type PurpleOverview, purpleApi } from "@/lib/purple-api";
import { securityApi } from "@/lib/security-api";
import type { IntelStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Blue Team SOC overview. Expands the existing defensive infrastructure (threat-
// intel feed, autonomous hunting, log connections, attack-defense detection) into
// one SOC console — the "overview dashboard" shared by CABTA, SamiGPT (ai-soc-
// agent) and AiSOC — built entirely on Cardinalize's existing APIs.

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

export default function DefensiveSocPage() {
  const t = useTranslations("soc");
  const tp = useTranslations("purple");

  const [intel, setIntel] = React.useState<IntelStatus | null>(null);
  const [overview, setOverview] = React.useState<PurpleOverview | null>(null);
  const [hunts, setHunts] = React.useState<{ id: string; status: string; term?: string; updated_at: string }[]>([]);
  const [sources, setSources] = React.useState<{ enabled: boolean }[]>([]);
  const [refreshing, setRefreshing] = React.useState(false);

  const load = React.useCallback(async () => {
    const [intelRes, ov, huntRes, srcRes] = await Promise.all([
      api.intelStatus().catch(() => null),
      purpleApi.overview(1, 6).catch(() => null),
      huntingApi.list().catch(() => ({ hunts: [] })),
      securityApi.sources().catch(() => ({ sources: [] })),
    ]);
    if (intelRes) setIntel(intelRes);
    if (ov) setOverview(ov);
    setHunts(huntRes.hunts ?? []);
    setSources(srcRes.sources ?? []);
  }, []);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 10000);
    return () => clearInterval(timer);
  }, [load]);

  const refreshIntel = async () => {
    setRefreshing(true);
    try {
      await api.refreshIntel();
      await load();
    } catch {
      /* ignore */
    } finally {
      setRefreshing(false);
    }
  };

  const stats = overview?.stats;
  const coverage = stats?.total_findings ? Math.round((stats.validated / stats.total_findings) * 100) : 0;
  const detectRate =
    stats && stats.detected + stats.missed > 0
      ? Math.round((stats.detected / (stats.detected + stats.missed)) * 100)
      : 0;
  const runningHunts = hunts.filter((h) => h.status === "running").length;
  const enabledSources = sources.filter((s) => s.enabled).length;
  const recent = overview?.items ?? [];
  const num = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <ShieldIcon className="size-5 text-blue-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">BLUE TEAM</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/defensive/forensics">
              {t("quick.forensics")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
          <Button variant="outline" size="sm" disabled={refreshing} onClick={refreshIntel}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : undefined} />
            {t("intel.refresh")}
          </Button>
        </div>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Top stat cards ── */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {/* Threat intel feed */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <DatabaseIcon className="size-4 text-muted-foreground" />
                {t("intel.title")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <div className="grid grid-cols-3 gap-2">
                <MiniStat label={t("intel.cve")} value={num(intel?.cve?.count)} />
                <MiniStat label={t("intel.cwe")} value={num(intel?.cwe?.count)} />
                <MiniStat label={t("intel.kev")} value={num(intel?.kev?.count)} />
              </div>
              <p className="text-[11px] text-muted-foreground">
                {intel?.enabled === false
                  ? t("intel.disabled")
                  : t("intel.lastRefresh", { value: fmtRel(intel?.last_refresh) })}
              </p>
            </CardContent>
          </Card>

          {/* Detection coverage */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <ShieldCheckIcon className="size-4 text-muted-foreground" />
                {t("coverage.title")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-semibold tabular-nums">{stats ? `${detectRate}%` : "—"}</span>
                <span className="text-xs text-muted-foreground">{t("coverage.detectRate")}</span>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px]">
                <span className="text-emerald-400">
                  {t("coverage.detected")} {num(stats?.detected)}
                </span>
                <span className="text-red-400">
                  {t("coverage.missed")} {num(stats?.missed)}
                </span>
                <span className="text-violet-400">
                  {t("coverage.blocked")} {num(stats?.blocked)}
                </span>
              </div>
            </CardContent>
          </Card>

          {/* Hunting */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <RadarIcon className="size-4 text-muted-foreground" />
                {t("hunting.title")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-semibold tabular-nums">{num(hunts.length)}</span>
                <span className="text-xs text-muted-foreground">
                  {runningHunts > 0 ? t("hunting.running", { count: runningHunts }) : t("hunting.total")}
                </span>
              </div>
              <Link
                href="/defensive/hunting"
                className="flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground"
              >
                {t("hunting.view")} <ArrowUpRightIcon className="size-3" />
              </Link>
            </CardContent>
          </Card>

          {/* Log sources */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <PlugIcon className="size-4 text-muted-foreground" />
                {t("sources.title")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-semibold tabular-nums">{num(enabledSources)}</span>
                <span className="text-xs text-muted-foreground">/ {num(sources.length)}</span>
              </div>
              <Link
                href="/function/purple/sources"
                className="flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground"
              >
                {t("sources.view")} <ArrowUpRightIcon className="size-3" />
              </Link>
            </CardContent>
          </Card>
        </div>

        {/* ── Recent detections + Hunting activity ── */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Recent detections */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="flex flex-row items-center justify-between py-5">
              <div>
                <CardTitle className="text-base">{t("recent.title")}</CardTitle>
                <CardDescription>{t("recent.desc")}</CardDescription>
              </div>
              <Button variant="ghost" size="sm" asChild>
                <Link href="/defensive/forensics">
                  <FingerprintIcon />
                </Link>
              </Button>
            </CardHeader>
            <div className="divide-y border-t">
              {recent.length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">{t("recent.empty")}</div>
              ) : (
                recent.map((item) => (
                  <Link
                    key={item.finding_id}
                    href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                    className="flex items-center gap-3 px-5 py-3 transition-colors hover:bg-muted/30"
                  >
                    <StatusBadge domain="severity" value={item.severity} dot className="shrink-0 px-1.5 py-0 text-[10px]" />
                    <span className="min-w-0 flex-1 truncate text-sm font-medium">
                      {item.name || item.vulnclass || `#${item.finding_id}`}
                    </span>
                    <span
                      className={cn(
                        "shrink-0 text-xs",
                        item.detection === "detected"
                          ? "text-emerald-400"
                          : item.detection === "missed"
                            ? "text-red-400"
                            : "text-muted-foreground",
                      )}
                    >
                      {tp(`detectionResult.${item.detection}`)}
                    </span>
                  </Link>
                ))
              )}
            </div>
          </Card>

          {/* Hunting activity */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="flex flex-row items-center justify-between py-5">
              <div>
                <CardTitle className="text-base">{t("hunting.recent")}</CardTitle>
                <CardDescription>{t("hunting.recentDesc")}</CardDescription>
              </div>
              <Button variant="ghost" size="sm" asChild>
                <Link href="/defensive/hunting">
                  <RadarIcon />
                </Link>
              </Button>
            </CardHeader>
            <div className="divide-y border-t">
              {hunts.length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">{t("hunting.empty")}</div>
              ) : (
                hunts.slice(0, 6).map((h) => (
                  <div key={h.id} className="flex items-center gap-3 px-5 py-3">
                    <StatusBadge domain="task" value={h.status} dot className="shrink-0 px-1.5 py-0 text-[10px]" />
                    <span className="min-w-0 flex-1 truncate text-sm">{h.term || h.id}</span>
                    <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{fmtRel(h.updated_at)}</span>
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

function MiniStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-2 text-center">
      <p className="text-lg font-semibold tabular-nums">{value}</p>
      <p className="text-[10px] text-muted-foreground">{label}</p>
    </div>
  );
}
