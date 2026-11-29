import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Info, Loader2, Play, Radar, Search, Square } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DevicesTable } from "@/features/devices/DevicesTable";
import { PublicConfirmDialog } from "@/components/PublicConfirmDialog";
import type { DiscoveryOptions } from "@/lib/bindings";
import {
  DEFAULT_DISCOVERY_OPTIONS,
  LAST_DISCOVERY_KEY,
  hostSearchText,
  hostsFromEvents,
  latestProgress,
  needsPublicConfirmation,
  useDiscovery,
  useLastDiscovery,
  useSuggestedTargets,
} from "@/lib/discovery";
import { EXTENDED_MODE_ANCHOR } from "@/lib/privilege";
import { useAppInfo } from "@/lib/queries";

const METHODS = ["ping", "arp", "mdns", "ssdp", "netbios", "reverseDns"] as const;
type Method = (typeof METHODS)[number];

export function DevicesPage() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const suggestions = useSuggestedTargets();
  const last = useLastDiscovery();
  const discovery = useDiscovery();
  const extended = useAppInfo().data?.privilegeMode === "extended";

  // `null` = not edited yet: follow the default suggestion.
  const [typedTarget, setTypedTarget] = useState<string | null>(null);
  const [options, setOptions] = useState<DiscoveryOptions>(DEFAULT_DISCOVERY_OPTIONS);
  const [filter, setFilter] = useState("");
  const [dismissedError, setDismissedError] = useState<unknown>(null);

  const target = typedTarget ?? suggestions.data?.[0]?.cidr ?? "";
  const events = discovery.events;
  const finished = events.find((e) => e.type === "finished");
  const failed = events.find((e) => e.type === "failed");
  const progress = latestProgress(events);

  // While scanning (and until the saved result is reloaded) show live hosts.
  const showLive =
    events.length > 0 && !(finished?.type === "finished" && last.data?.scan.id === finished.scanId);
  const hosts = useMemo(
    () => (showLive ? hostsFromEvents(events) : (last.data?.hosts ?? [])),
    [showLive, events, last.data],
  );
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return q ? hosts.filter((h) => hostSearchText(h).includes(q)) : hosts;
  }, [hosts, filter]);

  const run = async (confirmPublic: boolean) => {
    // The raw ARP sweep needs extended mode; never send it otherwise.
    await discovery.run(target, { ...options, arpSweep: extended && options.arpSweep === true }, confirmPublic);
  };

  // Reload the saved scan (with first/last seen times) once a run finishes.
  const finishedScanId = finished?.type === "finished" ? finished.scanId : null;
  useEffect(() => {
    if (finishedScanId !== null) {
      void queryClient.invalidateQueries({ queryKey: LAST_DISCOVERY_KEY });
    }
  }, [finishedScanId, queryClient]);

  // A public range was rejected: ask for confirmation (until dismissed).
  const askConfirm =
    needsPublicConfirmation(discovery.startError) && discovery.startError !== dismissedError;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(false);
  };

  const toggle = (m: Method, on: boolean) => setOptions((o) => ({ ...o, [m]: on }));

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("devices.title")}</h1>
        <p className="text-muted-foreground">{t("devices.subtitle")}</p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radar className="size-4 text-primary" />
            {t("devices.scan.title")}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[auto_1fr_auto] sm:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="scan-suggestion">{t("devices.scan.suggestions")}</Label>
              <NativeSelect
                id="scan-suggestion"
                className="w-64"
                value={suggestions.data?.some((s) => s.cidr === target) ? target : ""}
                onChange={(e) => e.target.value && setTypedTarget(e.target.value)}
              >
                <option value="">{t("devices.scan.custom")}</option>
                {suggestions.data?.map((s) => (
                  <option key={s.cidr} value={s.cidr}>
                    {s.cidr} — {s.interface}
                  </option>
                ))}
              </NativeSelect>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="scan-target">{t("devices.scan.target")}</Label>
              <Input
                id="scan-target"
                value={target}
                onChange={(e) => setTypedTarget(e.target.value)}
                placeholder={t("devices.scan.targetPlaceholder")}
                required
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            {discovery.running ? (
              <Button type="button" variant="destructive" onClick={discovery.cancel}>
                <Square /> {t("devices.scan.cancel")}
              </Button>
            ) : (
              <Button type="submit">
                <Play /> {t("devices.scan.start")}
              </Button>
            )}
          </form>

          <fieldset className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <legend className="sr-only">{t("devices.scan.methods")}</legend>
            {METHODS.map((m) => (
              <div key={m} className="flex items-center gap-2">
                <Checkbox
                  id={`method-${m}`}
                  checked={options[m]}
                  disabled={discovery.running}
                  onCheckedChange={(v) => toggle(m, v === true)}
                />
                <Label htmlFor={`method-${m}`} className="font-normal">
                  {t(`devices.method.${m}`)}
                </Label>
              </div>
            ))}
          </fieldset>
          <div className="flex items-start gap-2">
            <Checkbox
              id="method-arpSweep"
              className="mt-0.5"
              checked={extended && options.arpSweep === true}
              disabled={!extended || discovery.running}
              onCheckedChange={(v) => setOptions((o) => ({ ...o, arpSweep: v === true }))}
            />
            <div className="space-y-0.5">
              <Label htmlFor="method-arpSweep" className="font-normal">
                {t("devices.method.arpSweep")}
                <Badge variant="outline">{t("privilegeMode.extended")}</Badge>
              </Label>
              <p className="text-xs text-muted-foreground">
                {extended ? (
                  t("devices.scan.arpSweepHint")
                ) : (
                  <>
                    {t("devices.scan.arpSweepUnavailable")}{" "}
                    <Link
                      to={{ pathname: "/settings", hash: EXTENDED_MODE_ANCHOR }}
                      className="text-primary underline-offset-4 hover:underline"
                    >
                      {t("devices.scan.extendedHow")}
                    </Link>
                  </>
                )}
              </p>
            </div>
          </div>
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <Info className="size-3.5" />
            {t("devices.scan.methodsHint")}
          </p>

          {discovery.running && progress && (
            <div className="space-y-1" data-testid="scan-progress">
              <div className="flex items-center justify-between text-sm">
                <span className="flex items-center gap-2">
                  <Loader2 className="size-4 animate-spin" />
                  {t(`devices.phase.${progress.phase}`)}
                </span>
                {progress.total > 1 && (
                  <span className="font-mono text-xs text-muted-foreground">
                    {t("devices.progress", { done: progress.done, total: progress.total })}
                  </span>
                )}
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full bg-primary transition-[width]"
                  style={{ width: `${progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0}%` }}
                />
              </div>
            </div>
          )}

          {discovery.startError != null && !needsPublicConfirmation(discovery.startError) && (
            <ErrorAlert error={discovery.startError} />
          )}
          {failed?.type === "failed" && <ErrorAlert error={failed.error} />}
          {finished?.type === "finished" && finished.cancelled && (
            <p className="text-sm text-muted-foreground">{t("devices.scanCancelled")}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <CardTitle className="text-base">
            {last.data && !showLive
              ? t("devices.lastScan", {
                  target: last.data.scan.target,
                  date: new Date(last.data.scan.startedMs ?? 0).toLocaleString(i18n.language),
                  count: last.data.hosts.length,
                })
              : t("devices.count", { count: hosts.length })}
          </CardTitle>
          <div className="relative w-72">
            <Search className="absolute top-2 left-2.5 size-4 text-muted-foreground" />
            <Input
              aria-label={t("devices.filterPlaceholder")}
              placeholder={t("devices.filterPlaceholder")}
              className="pl-8"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
        </CardHeader>
        <CardContent>
          {hosts.length === 0 && !discovery.running ? (
            <p className="text-sm text-muted-foreground">{t("devices.noScan")}</p>
          ) : (
            <DevicesTable hosts={visible} />
          )}
        </CardContent>
      </Card>

      <PublicConfirmDialog
        target={askConfirm ? target : null}
        onCancel={() => setDismissedError(discovery.startError)}
        onConfirm={() => {
          setDismissedError(discovery.startError);
          void run(true);
        }}
      />
    </div>
  );
}
