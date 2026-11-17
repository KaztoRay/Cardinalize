"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  CrosshairIcon,
  PlayIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  SwordsIcon,
  TargetIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { BenchmarkStatus, Finding, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

// Red Team Operations console. Frames Cardinalize's autonomous pentests as red-team
// engagements/operations and surfaces the independent-verifier quality — the two
// patterns shared by Decepticon, RedAmon, Xalgorix, RedteamAgent (phased engagement
// + adversarial verification). Built on existing APIs (tasks, benchmark); no new
// backend.

function fmtRel(unix?: number): string {
  if (!unix) return "—";
  const s = Math.floor(Date.now() / 1000 - unix);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

export default function OperationsPage() {
  const t = useTranslations("ops");

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [bench, setBench] = React.useState<BenchmarkStatus | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [running, setRunning] = React.useState(false);
  const [restartId, setRestartId] = React.useState<string | null>(null);
  const [goalCount, setGoalCount] = React.useState("");
  const [restartBusy, setRestartBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    const [tr, bs, fs] = await Promise.all([
      api.tasks().catch(() => ({ tasks: [], active: "" })),
      api.benchmarkStatus().catch(() => null),
      api.findings().catch(() => [] as Finding[]),
    ]);
    setTasks(tr.tasks);
    if (bs) setBench(bs);
    setFindings(fs);
  }, []);

  // Live false-positive rate from actual findings: detection creates findings, the
  // verifier marks each confirmed (true positive) or false_positive (오탐). FP rate
  // = 오탐 / (확정 + 오탐) over findings that reached a verdict.
  const live = React.useMemo(() => {
    let tp = 0;
    let fp = 0;
    let pending = 0;
    for (const f of findings) {
      if (f.status === "confirmed" || f.status === "resolved" || f.status === "fixed") tp += 1;
      else if (f.status === "false_positive") fp += 1;
      else if (f.status === "pending" || f.status === "in_progress") pending += 1;
    }
    const verified = tp + fp;
    return { tp, fp, pending, verified, fpRate: verified > 0 ? Math.round((fp / verified) * 100) : null };
  }, [findings]);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => clearInterval(timer);
  }, [load]);

  const runBenchmark = async () => {
    setRunning(true);
    try {
      await api.runBenchmark();
      await load();
    } catch {
      /* ignore */
    } finally {
      setRunning(false);
    }
  };

  const byStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const task of tasks) m[task.status] = (m[task.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const totalFindings = React.useMemo(
    () =>
      tasks.reduce(
        (n, task) =>
          n +
          (task.findings
            ? task.findings.critical + task.findings.high + task.findings.medium + task.findings.low
            : 0),
        0,
      ),
    [tasks],
  );

  const sorted = React.useMemo(
    () =>
      [...tasks].sort(
        (a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0),
      ),
    [tasks],
  );

  const summary = bench?.summary;
  const num = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());
  const pct = (v: number | undefined) => (v == null ? "—" : `${Math.round(v * 100)}%`);

  return (
    <div className="flex flex-1 flex-col">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <SidebarTrigger className="-ml-1" />
          <SwordsIcon className="size-5 text-red-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">RED TEAM</Badge>
        </div>
        <Button variant="outline" size="sm" asChild>
          <Link href="/function/tasks">
            {t("newOperation")}
            <ArrowUpRightIcon />
          </Link>
        </Button>
      </header>

      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("subtitle")}</p>

        {/* ── Summary ── */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <SummaryStat icon={TargetIcon} label={t("summary.operations")} value={num(tasks.length)} />
          <SummaryStat
            icon={CrosshairIcon}
            label={t("summary.active")}
            value={num(byStatus.running ?? 0)}
            tone={(byStatus.running ?? 0) > 0 ? "text-blue-400" : undefined}
          />
          <SummaryStat icon={SwordsIcon} label={t("summary.findings")} value={num(totalFindings)} />
          <SummaryStat icon={ShieldCheckIcon} label={t("summary.precision")} value={pct(summary?.precision)} />
        </div>

        {/* ── Verifier quality (independent verification) ── */}
        <Card className="border-red-500/20">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheckIcon className="size-4 text-red-400" />
                {t("verifier.title")}
              </CardTitle>
              <CardDescription>{t("verifier.desc")}</CardDescription>
            </div>
            <Button variant="outline" size="sm" disabled={running || bench?.running} onClick={runBenchmark}>
              <PlayIcon className={running || bench?.running ? "animate-pulse" : undefined} />
              {bench?.running ? t("verifier.running") : t("verifier.run")}
            </Button>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Metric label={t("verifier.detectRate")} value={pct(summary?.detection_rate)} tone="text-emerald-400" />
            <Metric label={t("verifier.precision")} value={pct(summary?.precision)} />
            <Metric label={t("verifier.fpRate")} value={pct(summary?.false_positive_rate)} tone="text-red-400" />
            <Metric label="TP" value={num(summary?.tp)} />
            <Metric label="FP" value={num(summary?.fp)} tone="text-red-400" />
            <Metric label="FN" value={num(summary?.fn)} tone="text-amber-400" />
          </CardContent>
        </Card>

        {/* ── Live false-positive rate (detection vs verification) ── */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4 text-red-400" />
              {t("live.title")}
            </CardTitle>
            <CardDescription>{t("live.desc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-5">
            <Metric
              label={t("live.fpRate")}
              value={live.fpRate == null ? "—" : `${live.fpRate}%`}
              tone={live.fpRate != null && live.fpRate > 0 ? "text-red-400" : "text-emerald-400"}
            />
            <Metric label={t("live.verified")} value={num(live.verified)} />
            <Metric label={t("live.tp")} value={num(live.tp)} tone="text-emerald-400" />
            <Metric label={t("live.fp")} value={num(live.fp)} tone="text-red-400" />
            <Metric label={t("live.pending")} value={num(live.pending)} tone="text-amber-400" />
          </CardContent>
        </Card>

        {/* ── Operations table ── */}
        <Card className="overflow-hidden p-0">
          <div className="flex items-center justify-between border-b px-4 py-3">
            <div className="flex items-center gap-1.5 text-sm font-semibold">
              <CrosshairIcon className="size-4 text-muted-foreground" />
              {t("table.title")}
            </div>
            <Link
              href="/function/tasks"
              className="flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground"
            >
              {t("table.all")} <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b">
                {[
                  t("table.operation"),
                  t("table.status"),
                  t("table.engine"),
                  t("table.goals"),
                  t("table.findings"),
                  t("table.last"),
                  t("table.action"),
                ].map((h) => (
                  <th
                    key={h}
                    className="px-4 py-2 text-left text-[9px] font-semibold uppercase tracking-widest text-muted-foreground"
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sorted.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-sm text-muted-foreground">
                    {t("table.empty")}
                  </td>
                </tr>
              ) : (
                sorted.slice(0, 15).map((task) => {
                  const goalsPct = task.goals_total
                    ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100)
                    : null;
                  const f = task.findings;
                  return (
                    <tr key={task.id} className="border-b last:border-0 transition-colors hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-3">
                        <Link href={`/function/tasks/detail?id=${task.id}`} className="group flex flex-col">
                          <span className="truncate font-medium group-hover:underline">{task.description}</span>
                          <span className="truncate font-mono text-[10px] text-muted-foreground">{task.id}</span>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="task" value={task.status} dot className="px-1.5 py-0 text-[10px]" />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="engine" value={task.engine_mode ?? "idle"} className="px-1.5 py-0 text-[10px]" />
                      </td>
                      <td className="px-4 py-3">
                        {goalsPct !== null ? (
                          <div className="flex items-center gap-2">
                            <Progress value={goalsPct} className="h-1 w-14" />
                            <span className="tabular-nums text-muted-foreground">
                              {task.goals_met ?? 0}/{task.goals_total}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {f && f.critical + f.high + f.medium + f.low > 0 ? (
                          <div className="flex flex-wrap gap-1 text-[10px]">
                            {f.critical > 0 && <span className="text-rose-500">C{f.critical}</span>}
                            {f.high > 0 && <span className="text-red-400">H{f.high}</span>}
                            {f.medium > 0 && <span className="text-amber-400">M{f.medium}</span>}
                            {f.low > 0 && <span className="text-slate-400">L{f.low}</span>}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums text-muted-foreground">
                        {fmtRel(task.last_activity_unix ?? task.created_unix)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            setRestartId(task.id);
                            setGoalCount("");
                          }}
                        >
                          <RotateCcwIcon data-icon="inline-start" />
                          {t("table.restart")}
                        </Button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </Card>
      </div>

      <Dialog open={restartId !== null} onOpenChange={(open) => !open && !restartBusy && setRestartId(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("restart.title")}</DialogTitle>
            <DialogDescription>{t("restart.desc")}</DialogDescription>
          </DialogHeader>
          <Field>
            <FieldLabel htmlFor="op-goal-count">{t("restart.goalLabel")}</FieldLabel>
            <Input
              id="op-goal-count"
              type="number"
              min={0}
              max={100}
              value={goalCount}
              onChange={(e) => setGoalCount(e.target.value)}
              placeholder={t("restart.goalPlaceholder")}
            />
            <FieldDescription>{t("restart.goalHint")}</FieldDescription>
          </Field>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRestartId(null)} disabled={restartBusy}>
              {t("restart.cancel")}
            </Button>
            <Button
              disabled={restartBusy}
              onClick={async () => {
                if (!restartId) return;
                setRestartBusy(true);
                try {
                  const n = Number.parseInt(goalCount, 10);
                  await api.restartTask(restartId, Number.isFinite(n) ? n : 0);
                  toast.success(t("restart.done"));
                  setRestartId(null);
                  void load();
                } catch (e) {
                  toast.error(t("restart.failed", { error: (e as Error).message }));
                } finally {
                  setRestartBusy(false);
                }
              }}
            >
              {t("restart.confirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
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

function Metric({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p className={cn("mt-1 text-xl font-semibold tabular-nums", tone)}>{value}</p>
    </div>
  );
}
