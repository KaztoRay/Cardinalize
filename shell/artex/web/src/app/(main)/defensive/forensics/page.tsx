"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, FingerprintIcon, PlugIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import { type PurpleOverview, purpleApi } from "@/lib/purple-api";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";

// Blue Team forensics console: extends the existing defensive infrastructure with
// an evidence timeline (attack-defense detection/prevention results over time) and
// IOC aggregation (indicators drawn from confirmed findings' bound assets). Draws
// on the forensics/evidence-ledger concepts of CABTA and AiSOC; uses only existing
// Cardinalize APIs — no new backend.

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

interface IOCGroup {
  type: string;
  labels: string[];
}

export default function ForensicsPage() {
  const t = useTranslations("forensics");
  const tp = useTranslations("purple");

  const [overview, setOverview] = React.useState<PurpleOverview | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      const [ov, fs] = await Promise.all([
        purpleApi.overview(1, 30).catch(() => null),
        api.findings().catch(() => []),
      ]);
      if (!alive) return;
      if (ov) setOverview(ov);
      setFindings(fs);
    };
    void load();
    const timer = setInterval(() => void load(), 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // Evidence timeline: attack-defense verifications, most recently updated first.
  const timeline = React.useMemo(
    () => [...(overview?.items ?? [])].sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at)),
    [overview],
  );

  // IOC aggregation: unique indicators drawn from confirmed findings' bound assets,
  // grouped by asset type (ip / subdomain / endpoint / app / …).
  const iocGroups = React.useMemo<IOCGroup[]>(() => {
    const byType = new Map<string, Set<string>>();
    for (const f of findings) {
      for (const a of f.assets ?? []) {
        if (!a.label) continue;
        const set = byType.get(a.type) ?? new Set<string>();
        set.add(a.label);
        byType.set(a.type, set);
      }
    }
    return [...byType.entries()]
      .map(([type, labels]) => ({ type, labels: [...labels] }))
      .sort((a, b) => b.labels.length - a.labels.length);
  }, [findings]);

  const totalIOCs = iocGroups.reduce((n, g) => n + g.labels.length, 0);
  const stats = overview?.stats;

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <FingerprintIcon className="size-5 text-blue-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">FORENSICS</Badge>
        </div>
        <Button variant="outline" size="sm" asChild>
          <Link href="/function/purple/sources">
            {t("logSources")}
            <PlugIcon />
          </Link>
        </Button>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Summary ── */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <SummaryStat label={t("summary.evidence")} value={(overview?.items.length ?? 0).toLocaleString()} />
          <SummaryStat label={t("summary.detected")} value={(stats?.detected ?? 0).toLocaleString()} tone="text-emerald-400" />
          <SummaryStat label={t("summary.missed")} value={(stats?.missed ?? 0).toLocaleString()} tone="text-red-400" />
          <SummaryStat label={t("summary.iocs")} value={totalIOCs.toLocaleString()} />
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.6fr_1fr]">
          {/* ── Evidence timeline ── */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="py-5">
              <CardTitle className="text-base">{t("timeline.title")}</CardTitle>
              <CardDescription>{t("timeline.desc")}</CardDescription>
            </CardHeader>
            <div className="divide-y border-t">
              {timeline.length === 0 ? (
                <div className="py-12 text-center text-sm text-muted-foreground">{t("timeline.empty")}</div>
              ) : (
                timeline.map((item) => (
                  <Link
                    key={item.finding_id}
                    href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                    className="flex flex-wrap items-center gap-3 px-5 py-3 transition-colors hover:bg-muted/30"
                  >
                    <StatusBadge domain="severity" value={item.severity} dot className="shrink-0 px-1.5 py-0 text-[10px]" />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">
                        {item.name || item.vulnclass || `#${item.finding_id}`}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
                        <span>#{item.finding_id}</span>
                        {item.execution_id ? <span>· exec #{item.execution_id}</span> : null}
                        {item.execution_status ? <span>· {tp(`execution.status.${item.execution_status}`)}</span> : null}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span
                        className={cn(
                          "rounded border px-1.5 py-0 text-[10px]",
                          item.detection === "detected"
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                            : item.detection === "missed"
                              ? "border-red-500/30 bg-red-500/10 text-red-400"
                              : "text-muted-foreground",
                        )}
                      >
                        {tp(`detectionResult.${item.detection}`)}
                      </span>
                      <span className="text-[11px] text-muted-foreground">{tp(`preventionResult.${item.prevention}`)}</span>
                      <span className="w-8 text-right text-[11px] tabular-nums text-muted-foreground">
                        {fmtRel(item.updated_at)}
                      </span>
                    </div>
                  </Link>
                ))
              )}
            </div>
          </Card>

          {/* ── IOC indicators ── */}
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="py-5">
              <CardTitle className="text-base">{t("ioc.title")}</CardTitle>
              <CardDescription>{t("ioc.desc")}</CardDescription>
            </CardHeader>
            <div className="divide-y border-t">
              {iocGroups.length === 0 ? (
                <div className="py-12 text-center text-sm text-muted-foreground">{t("ioc.empty")}</div>
              ) : (
                iocGroups.map((group) => (
                  <div key={group.type} className="px-5 py-3">
                    <div className="mb-1.5 flex items-center justify-between">
                      <span className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                        {group.type}
                      </span>
                      <Badge variant="outline" className="text-[10px]">
                        {group.labels.length}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {group.labels.slice(0, 12).map((label) => (
                        <span
                          key={label}
                          className="max-w-full truncate rounded border bg-muted/20 px-1.5 py-0.5 font-mono text-[10px]"
                          title={label}
                        >
                          {label}
                        </span>
                      ))}
                      {group.labels.length > 12 ? (
                        <span className="px-1 py-0.5 text-[10px] text-muted-foreground">
                          {t("ioc.more", { count: group.labels.length - 12 })}
                        </span>
                      ) : null}
                    </div>
                  </div>
                ))
              )}
            </div>
            <div className="border-t px-5 py-3">
              <Link
                href="/function/findings"
                className="flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground"
              >
                {t("ioc.viewFindings")} <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

function SummaryStat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p className={cn("mt-1 text-2xl font-semibold tabular-nums", tone)}>{value}</p>
    </div>
  );
}
