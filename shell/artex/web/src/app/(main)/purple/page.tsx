"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  FingerprintIcon,
  NetworkIcon,
  PlugIcon,
  RadarIcon,
  ScanSearchIcon,
  ShieldCheckIcon,
  SwordsIcon,
  TargetIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import { type PurpleOverview, purpleApi } from "@/lib/purple-api";
import { cn } from "@/lib/utils";

// Purple Team command center: one screen that unites Red Team (offensive) and
// Blue Team (defensive) operations, with the attack-defense verification loop
// (purpleApi.overview) as the shared scoreboard. It reuses existing routes and
// APIs — no new backend — so it is a navigational hub plus live counts.

interface QuickLink {
  readonly id: string;
  readonly href: string;
  readonly icon: React.ElementType;
}

const RED_LINKS: readonly QuickLink[] = [
  { id: "tasks", href: "/function/tasks", icon: TargetIcon },
  { id: "findings", href: "/function/findings", icon: BugIcon },
  { id: "assets", href: "/function/assets", icon: NetworkIcon },
  { id: "sourceReview", href: "/offensive/code-review", icon: ScanSearchIcon },
  { id: "traffic", href: "/function/traffic", icon: ActivityIcon },
];

const BLUE_LINKS: readonly QuickLink[] = [
  { id: "forensics", href: "/defensive/forensics", icon: FingerprintIcon },
  { id: "hunting", href: "/defensive/hunting", icon: RadarIcon },
  { id: "logSources", href: "/function/purple/sources", icon: PlugIcon },
];

const EXECUTION_METRICS = [
  "execution_total",
  "execution_detected",
  "execution_missed",
  "execution_blocked",
  "execution_inconclusive",
] as const;

export default function PurpleTeamPage() {
  const t = useTranslations("purpleTeam");
  const tp = useTranslations("purple");

  const [overview, setOverview] = React.useState<PurpleOverview | null>(null);
  const [runningTasks, setRunningTasks] = React.useState<number | null>(null);
  const [findingsCount, setFindingsCount] = React.useState<number | null>(null);
  const [assetCount, setAssetCount] = React.useState<number | null>(null);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [ov, taskRes, findings, counts] = await Promise.all([
          purpleApi.overview(1, 6).catch(() => null),
          api.tasks().catch(() => ({ tasks: [], active: "" })),
          api.findings().catch(() => []),
          api.assetCounts().catch(() => ({}) as Record<string, number>),
        ]);
        if (!alive) return;
        if (ov) setOverview(ov);
        setRunningTasks(taskRes.tasks.filter((task) => task.status === "running").length);
        setFindingsCount(findings.length);
        setAssetCount(Object.values(counts).reduce((a, b) => a + b, 0));
      } catch {
        /* transient errors — next poll retries */
      }
    };
    void load();
    const timer = setInterval(load, 10000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const stats = overview?.stats;
  const coverage = stats?.total_findings ? Math.round((stats.validated / stats.total_findings) * 100) : 0;
  const detectRate =
    stats && stats.detected + stats.missed > 0
      ? Math.round((stats.detected / (stats.detected + stats.missed)) * 100)
      : 0;

  const num = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());

  const loopMetrics = [
    { id: "total_findings", value: stats?.total_findings },
    { id: "validated", value: stats?.validated },
    { id: "detected", value: stats?.detected, tone: "text-emerald-400" },
    { id: "missed", value: stats?.missed, tone: "text-red-400" },
    { id: "blocked", value: stats?.blocked, tone: "text-violet-400" },
  ] as const;

  const recent = overview?.items ?? [];

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <ShieldCheckIcon className="size-5 text-violet-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">PURPLE</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/defensive/forensics">
              {t("blue.links.forensics")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
          <Button variant="outline" size="sm" asChild>
            <Link href="/function/purple">
              {t("openBoard")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
        </div>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Attack-defense verification scoreboard ── */}
        <Card className="border-violet-500/40 bg-violet-500/5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4 text-violet-500" />
              {t("loopTitle")}
            </CardTitle>
            <CardDescription>{t("loopDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {loopMetrics.map((m) => (
              <div key={m.id} className="rounded-lg bg-background/70 p-3">
                <p className="text-[11px] text-muted-foreground">{t(`metrics.${m.id}`)}</p>
                <p className={cn("mt-1 text-2xl font-semibold tabular-nums", "tone" in m ? m.tone : undefined)}>
                  {num(m.value)}
                </p>
              </div>
            ))}
            <div className="rounded-lg bg-background/70 p-3">
              <p className="text-[11px] text-muted-foreground">{t("metrics.coverage")}</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">{stats ? `${coverage}%` : "—"}</p>
            </div>
          </CardContent>
        </Card>

        {/* ── Automated execution metrics ── */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ActivityIcon className="size-4 text-muted-foreground" />
              {t("execTitle")}
            </CardTitle>
            <CardDescription>{t("execDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {EXECUTION_METRICS.map((key) => (
              <div key={key} className="rounded-lg border bg-muted/20 p-3">
                <p className="text-[11px] text-muted-foreground">{tp(`execution.metrics.${key}`)}</p>
                <p className="mt-1 text-2xl font-semibold tabular-nums">{num(stats?.[key])}</p>
              </div>
            ))}
          </CardContent>
        </Card>

        {/* ── Red / Blue columns ── */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Red Team */}
          <Card className="border-red-500/30">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <SwordsIcon className="size-4 text-red-400" />
                {t("redTitle")}
              </CardTitle>
              <CardDescription>{t("redDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid grid-cols-3 gap-2">
                <Stat label={t("red.running")} value={num(runningTasks)} />
                <Stat label={t("red.findings")} value={num(findingsCount)} />
                <Stat label={t("red.assets")} value={num(assetCount)} />
              </div>
              <div className="flex flex-col divide-y">
                {RED_LINKS.map((link) => (
                  <NavRow key={link.id} href={link.href} icon={link.icon} label={t(`red.links.${link.id}`)} />
                ))}
              </div>
            </CardContent>
          </Card>

          {/* Blue Team */}
          <Card className="border-blue-500/30">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheckIcon className="size-4 text-blue-400" />
                {t("blueTitle")}
              </CardTitle>
              <CardDescription>{t("blueDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid grid-cols-3 gap-2">
                <Stat label={t("blue.detectRate")} value={stats ? `${detectRate}%` : "—"} />
                <Stat label={t("blue.detected")} value={num(stats?.detected)} tone="text-emerald-400" />
                <Stat label={t("blue.missed")} value={num(stats?.missed)} tone="text-red-400" />
              </div>
              <div className="flex flex-col divide-y">
                {BLUE_LINKS.map((link) => (
                  <NavRow key={link.id} href={link.href} icon={link.icon} label={t(`blue.links.${link.id}`)} />
                ))}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* ── Recent verifications ── */}
        <Card className="gap-0 overflow-hidden py-0">
          <CardHeader className="flex flex-row items-center justify-between py-5">
            <div>
              <CardTitle className="text-base">{t("recentTitle")}</CardTitle>
              <CardDescription>{t("recentDesc")}</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link href="/function/purple">
                {t("openBoard")}
                <ArrowUpRightIcon />
              </Link>
            </Button>
          </CardHeader>
          <div className="divide-y border-t">
            {recent.length === 0 ? (
              <div className="py-10 text-center text-sm text-muted-foreground">{t("recentEmpty")}</div>
            ) : (
              recent.map((item) => (
                <Link
                  key={item.finding_id}
                  href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                  className="flex flex-wrap items-center gap-3 px-5 py-3 transition-colors hover:bg-muted/30"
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
                  <span className="shrink-0 text-xs text-muted-foreground">{tp(`preventionResult.${item.prevention}`)}</span>
                </Link>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p className={cn("mt-1 text-xl font-semibold tabular-nums", tone)}>{value}</p>
    </div>
  );
}

function NavRow({ href, icon: Icon, label }: { href: string; icon: React.ElementType; label: string }) {
  return (
    <Link
      prefetch={false}
      href={href}
      className="group flex items-center gap-2.5 py-2.5 text-sm transition-colors hover:text-foreground"
    >
      <Icon className="size-4 shrink-0 text-muted-foreground group-hover:text-foreground" />
      <span className="flex-1">{label}</span>
      <ArrowUpRightIcon className="size-3.5 shrink-0 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
    </Link>
  );
}
