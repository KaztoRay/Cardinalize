"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, CrosshairIcon, ShieldCheckIcon, TriangleAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { type PurpleOverview, purpleApi } from "@/lib/purple-api";
import { cn } from "@/lib/utils";

// Purple Team emulation coverage. Reframes the attack-defense verification record
// as a breach-and-attack-simulation coverage matrix — the shared goal of
// PurpleSharp, Atomic Red Team, Infection Monkey and CALDERA: emulate attack
// techniques, then measure which ones are detected vs. leave a visibility gap.
// Techniques are keyed on finding vulnclass; built on purpleApi.overview — no new
// backend.

interface TechRow {
  tech: string;
  total: number;
  detected: number;
  missed: number;
  notTested: number;
  blocked: number;
}

export default function CoveragePage() {
  const t = useTranslations("bas");
  const [data, setData] = React.useState<PurpleOverview | null>(null);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      const ov = await purpleApi.overview(1, 100).catch(() => null);
      if (alive && ov) setData(ov);
    };
    void load();
    const timer = setInterval(() => void load(), 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const rows = React.useMemo<TechRow[]>(() => {
    const byTech = new Map<string, TechRow>();
    for (const item of data?.items ?? []) {
      const tech = item.vulnclass || item.name || "unknown";
      const r = byTech.get(tech) ?? { tech, total: 0, detected: 0, missed: 0, notTested: 0, blocked: 0 };
      r.total += 1;
      if (item.detection === "detected") r.detected += 1;
      else if (item.detection === "missed") r.missed += 1;
      else r.notTested += 1;
      if (item.prevention === "blocked") r.blocked += 1;
      byTech.set(tech, r);
    }
    return [...byTech.values()].sort((a, b) => b.missed - a.missed || b.total - a.total);
  }, [data]);

  const techCount = rows.length;
  const gapCount = rows.filter((r) => r.missed > 0).length;
  const totalTested = rows.reduce((n, r) => n + r.detected + r.missed, 0);
  const totalDetected = rows.reduce((n, r) => n + r.detected, 0);
  const coverage = totalTested > 0 ? Math.round((totalDetected / totalTested) * 100) : 0;

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <CrosshairIcon className="size-5 text-violet-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">PURPLE</Badge>
        </div>
        <Button variant="outline" size="sm" asChild>
          <Link href="/function/purple">
            {t("board")}
            <ArrowUpRightIcon />
          </Link>
        </Button>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Summary ── */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <SummaryStat label={t("summary.techniques")} value={techCount.toLocaleString()} />
          <SummaryStat label={t("summary.coverage")} value={totalTested > 0 ? `${coverage}%` : "—"} />
          <SummaryStat label={t("summary.detected")} value={totalDetected.toLocaleString()} tone="text-emerald-400" />
          <SummaryStat
            label={t("summary.gaps")}
            value={gapCount.toLocaleString()}
            tone={gapCount > 0 ? "text-red-400" : undefined}
          />
        </div>

        {/* ── Coverage matrix ── */}
        <Card className="gap-0 overflow-hidden py-0">
          <CardHeader className="py-5">
            <CardTitle className="text-base">{t("matrix.title")}</CardTitle>
            <CardDescription>{t("matrix.desc")}</CardDescription>
          </CardHeader>
          {rows.length === 0 ? (
            <div className="border-t py-14 text-center text-sm text-muted-foreground">{t("matrix.empty")}</div>
          ) : (
            <table className="w-full border-collapse border-t text-sm">
              <thead>
                <tr className="border-b">
                  {[t("matrix.technique"), t("matrix.tested"), t("matrix.detected"), t("matrix.missed"), t("matrix.blocked"), t("matrix.coverage")].map(
                    (h) => (
                      <th
                        key={h}
                        className="px-4 py-2 text-left text-[9px] font-semibold uppercase tracking-widest text-muted-foreground"
                      >
                        {h}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const tested = r.detected + r.missed;
                  const cov = tested > 0 ? Math.round((r.detected / tested) * 100) : 0;
                  return (
                    <tr key={r.tech} className="border-b last:border-0 transition-colors hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium">{r.tech}</span>
                          {r.missed > 0 ? (
                            <TriangleAlertIcon className="size-3.5 shrink-0 text-red-400" aria-label={t("summary.gaps")} />
                          ) : null}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 tabular-nums">{r.total}</td>
                      <td className="px-4 py-2.5 tabular-nums text-emerald-400">{r.detected || "—"}</td>
                      <td className={cn("px-4 py-2.5 tabular-nums", r.missed > 0 ? "text-red-400" : "text-muted-foreground")}>
                        {r.missed || "—"}
                      </td>
                      <td className="px-4 py-2.5 tabular-nums text-violet-400">{r.blocked || "—"}</td>
                      <td className="px-4 py-2.5">
                        {tested > 0 ? (
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-20 overflow-hidden rounded-full bg-muted">
                              <div
                                className={cn(
                                  "h-full rounded-full",
                                  cov >= 80 ? "bg-emerald-500" : cov >= 50 ? "bg-amber-500" : "bg-red-500",
                                )}
                                style={{ width: `${cov}%` }}
                              />
                            </div>
                            <span className="tabular-nums text-muted-foreground">{cov}%</span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">{t("matrix.notTested")}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          <div className="flex items-center gap-2 border-t px-4 py-3 text-[11px] text-muted-foreground">
            <ShieldCheckIcon className="size-3.5" />
            {t("matrix.footnote")}
          </div>
        </Card>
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
