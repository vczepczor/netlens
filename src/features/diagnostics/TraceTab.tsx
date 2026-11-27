import { useState, type FormEvent } from "react";
import { Loader2, Play, Square } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DEFAULT_TRACE_OPTIONS, formatMs, useTraceroute } from "@/lib/diag";

export function TraceTab() {
  const { t } = useTranslation();
  const trace = useTraceroute();
  const [target, setTarget] = useState("");
  const [maxHops, setMaxHops] = useState(DEFAULT_TRACE_OPTIONS.maxHops);
  const [resolve, setResolve] = useState(true);

  const started = trace.events.find((e) => e.type === "started");
  const finished = trace.events.find((e) => e.type === "finished");
  const failed = trace.events.find((e) => e.type === "failed");
  const hops = trace.events.flatMap((e) => (e.type === "hop" ? [e.hop] : []));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void trace.run(target, { ...DEFAULT_TRACE_OPTIONS, maxHops, resolveHostnames: resolve });
  };

  return (
    <div className="space-y-4">
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
        <div className="space-y-1.5">
          <Label htmlFor="trace-target">{t("diagnostics.common.target")}</Label>
          <Input
            id="trace-target"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={t("diagnostics.common.targetPlaceholder")}
            required
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="trace-hops">{t("diagnostics.trace.maxHops")}</Label>
          <Input id="trace-hops" type="number" min={1} max={30} className="w-20" value={maxHops} onChange={(e) => setMaxHops(Number(e.target.value))} />
        </div>
        <div className="flex h-8 items-center gap-2">
          <Checkbox id="trace-resolve" checked={resolve} onCheckedChange={(v) => setResolve(v === true)} />
          <Label htmlFor="trace-resolve" className="font-normal">
            {t("diagnostics.trace.resolve")}
          </Label>
        </div>
        {trace.running ? (
          <Button type="button" variant="destructive" onClick={trace.cancel}>
            <Square /> {t("diagnostics.common.cancel")}
          </Button>
        ) : (
          <Button type="submit">
            <Play /> {t("diagnostics.common.start")}
          </Button>
        )}
      </form>

      {trace.startError != null && <ErrorAlert error={trace.startError} />}
      {failed?.type === "failed" && <ErrorAlert error={failed.error} />}

      {started?.type === "started" && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              {trace.running && <Loader2 className="size-4 animate-spin" />}
              {t("diagnostics.trace.header", { target: started.target, address: started.address, maxHops: started.maxHops })}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12">{t("diagnostics.trace.hop")}</TableHead>
                  <TableHead>{t("diagnostics.trace.host")}</TableHead>
                  <TableHead className="text-right">{t("diagnostics.trace.rtt")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {hops.map((hop) => (
                  <TableRow key={hop.ttl} className={hop.isDestination ? "font-medium" : undefined}>
                    <TableCell className="font-mono">{hop.ttl}</TableCell>
                    <TableCell>
                      {hop.address ? (
                        <>
                          {hop.hostname && <span>{hop.hostname} </span>}
                          <span className="font-mono text-muted-foreground">
                            {hop.hostname ? `(${hop.address})` : hop.address}
                          </span>
                        </>
                      ) : (
                        <span className="text-muted-foreground">* {t("diagnostics.trace.noAnswer")}</span>
                      )}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">
                      {hop.rttsMs.map((r) => (r == null ? "*" : `${formatMs(r)} ms`)).join("  ")}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {finished?.type === "finished" && (
              <p className="text-sm text-muted-foreground">
                {finished.cancelled
                  ? t("diagnostics.common.cancelled")
                  : finished.reached
                    ? t("diagnostics.trace.reached")
                    : t("diagnostics.trace.notReached")}
              </p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
