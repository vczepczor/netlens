import { useState, type FormEvent } from "react";
import { Loader2, Play, Square } from "lucide-react";
import { useTranslation } from "react-i18next";
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { LatencyStats, PingEvent, PingMethod } from "@/lib/bindings";
import { DEFAULT_PING_OPTIONS, formatMs, formatPercent, pingStats, usePing } from "@/lib/diag";

type MethodKind = PingMethod["kind"];

function StatsRow({ stats }: { stats: LatencyStats }) {
  const { t } = useTranslation();
  const items: [string, string][] = [
    [t("diagnostics.ping.stats.sent"), String(stats.sent)],
    [t("diagnostics.ping.stats.received"), String(stats.received)],
    [t("diagnostics.ping.stats.loss"), `${formatPercent(stats.lossPercent)} %`],
    [t("diagnostics.ping.stats.min"), `${formatMs(stats.minMs)} ms`],
    [t("diagnostics.ping.stats.avg"), `${formatMs(stats.avgMs)} ms`],
    [t("diagnostics.ping.stats.max"), `${formatMs(stats.maxMs)} ms`],
    [t("diagnostics.ping.stats.jitter"), `${formatMs(stats.jitterMs)} ms`],
  ];
  return (
    <dl className="grid grid-cols-4 gap-3 sm:grid-cols-7" data-testid="ping-stats">
      {items.map(([label, value]) => (
        <div key={label} className="rounded-lg border p-2">
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className="font-mono text-sm font-medium">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function RttChart({ events }: { events: PingEvent[] }) {
  const { t } = useTranslation();
  const config = {
    rtt: { label: t("diagnostics.ping.rtt"), color: "var(--primary)" },
  } satisfies ChartConfig;
  const data = events.flatMap((e) =>
    e.type === "reply" ? [{ seq: e.seq, rtt: e.rttMs }] : e.type === "timeout" ? [{ seq: e.seq, rtt: null }] : [],
  );
  if (data.length < 2) return null;

  return (
    <ChartContainer config={config} className="h-48 w-full">
      <LineChart data={data} margin={{ left: 4, right: 12, top: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="seq" tickLine={false} axisLine={false} />
        <YAxis width={56} tickLine={false} axisLine={false} unit=" ms" />
        <ChartTooltip content={<ChartTooltipContent />} />
        <Line dataKey="rtt" type="monotone" stroke="var(--color-rtt)" strokeWidth={2} dot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />
      </LineChart>
    </ChartContainer>
  );
}

export function PingTab() {
  const { t } = useTranslation();
  const ping = usePing();
  const [target, setTarget] = useState("");
  const [count, setCount] = useState(DEFAULT_PING_OPTIONS.count);
  const [intervalMs, setIntervalMs] = useState(DEFAULT_PING_OPTIONS.intervalMs);
  const [methodKind, setMethodKind] = useState<MethodKind>("auto");
  const [port, setPort] = useState(443);

  const started = ping.events.find((e) => e.type === "started");
  const finished = ping.events.find((e) => e.type === "finished");
  const failed = ping.events.find((e) => e.type === "failed");
  const stats = pingStats(ping.events);
  const rows = ping.events.filter((e) => e.type === "reply" || e.type === "timeout" || e.type === "unreachable");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const method: PingMethod = methodKind === "tcp" ? { kind: "tcp", port } : { kind: methodKind };
    void ping.run(target, { ...DEFAULT_PING_OPTIONS, count, intervalMs, method });
  };

  return (
    <div className="space-y-4">
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto_auto_auto] sm:items-end">
        <div className="space-y-1.5">
          <Label htmlFor="ping-target">{t("diagnostics.common.target")}</Label>
          <Input
            id="ping-target"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={t("diagnostics.common.targetPlaceholder")}
            required
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="ping-count">{t("diagnostics.ping.count")}</Label>
          <Input id="ping-count" type="number" min={1} max={100} className="w-20" value={count} onChange={(e) => setCount(Number(e.target.value))} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="ping-interval">{t("diagnostics.ping.interval")}</Label>
          <Input id="ping-interval" type="number" min={200} max={10000} step={100} className="w-24" value={intervalMs} onChange={(e) => setIntervalMs(Number(e.target.value))} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="ping-method">{t("diagnostics.ping.method")}</Label>
          <NativeSelect id="ping-method" value={methodKind} onChange={(e) => setMethodKind(e.target.value as MethodKind)} className="w-36">
            <option value="auto">{t("diagnostics.ping.methodAuto")}</option>
            <option value="icmp">{t("diagnostics.ping.methodIcmp")}</option>
            <option value="tcp">{t("diagnostics.ping.methodTcp")}</option>
          </NativeSelect>
        </div>
        {methodKind === "tcp" ? (
          <div className="space-y-1.5">
            <Label htmlFor="ping-port">{t("diagnostics.ping.port")}</Label>
            <Input id="ping-port" type="number" min={1} max={65535} className="w-24" value={port} onChange={(e) => setPort(Number(e.target.value))} />
          </div>
        ) : (
          <div />
        )}
        {ping.running ? (
          <Button type="button" variant="destructive" onClick={ping.cancel}>
            <Square /> {t("diagnostics.common.cancel")}
          </Button>
        ) : (
          <Button type="submit">
            <Play /> {t("diagnostics.common.start")}
          </Button>
        )}
      </form>

      {ping.startError != null && <ErrorAlert error={ping.startError} />}
      {failed?.type === "failed" && <ErrorAlert error={failed.error} />}

      {started?.type === "started" && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              {ping.running && <Loader2 className="size-4 animate-spin" />}
              {started.port != null
                ? t("diagnostics.ping.viaPort", { target: started.target, address: started.address, port: started.port })
                : t("diagnostics.ping.via", { target: started.target, address: started.address, method: started.method.toUpperCase() })}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {stats && <StatsRow stats={stats} />}
            {finished?.type === "finished" && finished.cancelled && (
              <p className="text-sm text-muted-foreground">{t("diagnostics.common.cancelled")}</p>
            )}
            {stats && stats.sent > 0 && stats.received === 0 && (
              <p className="text-sm text-muted-foreground">{t("diagnostics.ping.allLostHint")}</p>
            )}
            <RttChart events={ping.events} />
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12">{t("diagnostics.ping.seq")}</TableHead>
                  <TableHead>{t("diagnostics.ping.result")}</TableHead>
                  <TableHead className="text-right">{t("diagnostics.ping.time")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((e) => (
                  <TableRow key={e.type + ("seq" in e ? e.seq : "")}>
                    <TableCell className="font-mono">{"seq" in e ? e.seq : ""}</TableCell>
                    <TableCell>
                      {e.type === "reply" && t("diagnostics.ping.reply", { from: e.from })}
                      {e.type === "timeout" && <span className="text-muted-foreground">{t("diagnostics.ping.timeoutRow")}</span>}
                      {e.type === "unreachable" && (
                        <span className="text-destructive">
                          {e.from ? t("diagnostics.ping.unreachableFrom", { from: e.from }) : t("diagnostics.ping.unreachable")}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-right font-mono">
                      {e.type === "reply" ? `${formatMs(e.rttMs)} ms` : "—"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
