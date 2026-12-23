import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Info, Loader2, Play, ShieldAlert, ShieldCheck, Square } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { PublicConfirmDialog } from "@/components/PublicConfirmDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import { HostServices } from "@/features/scan/HostServices";
import type { PortProfile } from "@/lib/bindings";
import { needsPublicConfirmation, useLastDiscovery, useSuggestedTargets } from "@/lib/discovery";
import {
  DEFAULT_PORT_SCAN_OPTIONS,
  LAST_PORT_SCAN_KEY,
  groupByHost,
  latestPortProgress,
  servicesFromEvents,
  useLastPortScan,
  usePortScan,
} from "@/lib/portscan";
import { EXTENDED_MODE_ANCHOR } from "@/lib/privilege";
import { useAppInfo } from "@/lib/queries";
import { invalidateSecurity } from "@/lib/security";

type ProfileKind = PortProfile["kind"];

export function ScanPage() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const suggestions = useSuggestedTargets();
  const discovery = useLastDiscovery();
  const last = useLastPortScan();
  const scan = usePortScan();

  const [typedTarget, setTypedTarget] = useState<string | null>(searchParams.get("target"));
  const [profileKind, setProfileKind] = useState<ProfileKind>("common");
  const [customPorts, setCustomPorts] = useState("");
  const [knownHostsOnly, setKnownHostsOnly] = useState(true);
  const [identify, setIdentify] = useState(true);
  const [udp, setUdp] = useState(false);
  const [syn, setSyn] = useState(false);
  const extended = useAppInfo().data?.privilegeMode === "extended";
  const [dismissedError, setDismissedError] = useState<unknown>(null);

  const target = typedTarget ?? suggestions.data?.[0]?.cidr ?? "";
  const events = scan.events;
  const started = events.find((e) => e.type === "started");
  const finished = events.find((e) => e.type === "finished");
  const failed = events.find((e) => e.type === "failed");
  const fallback = events.find((e) => e.type === "techniqueFallback");
  const findings = events.find((e) => e.type === "findings");
  const progress = latestPortProgress(events);

  const finishedScanId = finished?.type === "finished" ? finished.scanId : null;
  useEffect(() => {
    if (finishedScanId !== null) {
      void queryClient.invalidateQueries({ queryKey: LAST_PORT_SCAN_KEY });
      invalidateSecurity(queryClient);
    }
  }, [finishedScanId, queryClient]);

  const showLive = events.length > 0 && !(finishedScanId !== null && last.data?.scan.id === finishedScanId);
  const services = useMemo(
    () => (showLive ? servicesFromEvents(events) : (last.data?.services ?? [])),
    [showLive, events, last.data],
  );
  const groups = useMemo(() => groupByHost(services), [services]);
  const names = useMemo(
    () => new Map((discovery.data?.hosts ?? []).map((h) => [h.ip, h.displayName])),
    [discovery.data],
  );

  const askConfirm = needsPublicConfirmation(scan.startError) && scan.startError !== dismissedError;

  const run = (confirmPublic: boolean) => {
    const profile: PortProfile =
      profileKind === "custom" ? { kind: "custom", ports: customPorts } : { kind: profileKind };
    // The SYN scan needs extended mode; never request it otherwise.
    const technique = extended && syn ? "syn" : "connect";
    void scan.run(target, { ...DEFAULT_PORT_SCAN_OPTIONS, profile, knownHostsOnly, identify, technique, udp }, confirmPublic);
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(false);
  };

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("scan.title")}</h1>
        <p className="text-muted-foreground">{t("scan.subtitle")}</p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>{t("scan.form.title")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_auto_auto] sm:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="scan-target">{t("scan.form.target")}</Label>
              <Input
                id="scan-target"
                value={target}
                onChange={(e) => setTypedTarget(e.target.value)}
                placeholder={t("scan.form.targetPlaceholder")}
                required
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="scan-profile">{t("scan.form.profile")}</Label>
              <NativeSelect
                id="scan-profile"
                className="w-48"
                value={profileKind}
                onChange={(e) => setProfileKind(e.target.value as ProfileKind)}
              >
                <option value="common">{t("scan.form.profiles.common")}</option>
                <option value="extended">{t("scan.form.profiles.extended")}</option>
                <option value="custom">{t("scan.form.profiles.custom")}</option>
              </NativeSelect>
            </div>
            {scan.running ? (
              <Button type="button" variant="destructive" onClick={scan.cancel}>
                <Square /> {t("scan.form.cancel")}
              </Button>
            ) : (
              <Button type="submit">
                <Play /> {t("scan.form.start")}
              </Button>
            )}
            {profileKind === "custom" && (
              <div className="space-y-1.5 sm:col-span-3">
                <Label htmlFor="scan-ports">{t("scan.form.customPorts")}</Label>
                <Input
                  id="scan-ports"
                  value={customPorts}
                  onChange={(e) => setCustomPorts(e.target.value)}
                  placeholder={t("scan.form.customPlaceholder")}
                  required
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            )}
          </form>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div className="flex items-center gap-2" title={t("scan.form.knownHostsOnlyHint")}>
              <Checkbox
                id="known-hosts"
                checked={knownHostsOnly}
                disabled={scan.running}
                onCheckedChange={(v) => setKnownHostsOnly(v === true)}
              />
              <Label htmlFor="known-hosts" className="font-normal">
                {t("scan.form.knownHostsOnly")}
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Checkbox id="identify" checked={identify} disabled={scan.running} onCheckedChange={(v) => setIdentify(v === true)} />
              <Label htmlFor="identify" className="font-normal">
                {t("scan.form.identify")}
              </Label>
            </div>
            <div className="flex items-center gap-2" title={t("scan.form.udpHint")}>
              <Checkbox id="udp-scan" checked={udp} disabled={scan.running} onCheckedChange={(v) => setUdp(v === true)} />
              <Label htmlFor="udp-scan" className="font-normal">
                {t("scan.form.udp")}
              </Label>
            </div>
            <div className="flex items-center gap-2" title={t("scan.form.synHint")}>
              <Checkbox
                id="syn-scan"
                checked={extended && syn}
                disabled={!extended || scan.running}
                onCheckedChange={(v) => setSyn(v === true)}
              />
              <Label htmlFor="syn-scan" className="font-normal">
                {t("scan.form.syn")}
                <Badge variant="outline">{t("privilegeMode.extended")}</Badge>
              </Label>
              {!extended && (
                <Link
                  to={{ pathname: "/settings", hash: EXTENDED_MODE_ANCHOR }}
                  className="text-xs text-primary underline-offset-4 hover:underline"
                >
                  {t("scan.form.extendedHow")}
                </Link>
              )}
            </div>
          </div>
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <Info className="size-3.5 shrink-0" />
            {t(extended && syn ? "scan.form.synHint" : "scan.form.hint")}
          </p>
          {udp && (
            <p className="flex items-center gap-2 text-xs text-muted-foreground" data-testid="udp-hint">
              <Info className="size-3.5 shrink-0" />
              {t("scan.form.udpHint")}
            </p>
          )}

          {scan.running && progress && (
            <div className="space-y-1" data-testid="portscan-progress">
              <div className="flex items-center justify-between text-sm">
                <span className="flex items-center gap-2">
                  <Loader2 className="size-4 animate-spin" />
                  {t(`scan.phase.${progress.phase}`)}
                  {started?.type === "started" && (
                    <span className="text-muted-foreground">
                      ({t("scan.started", { hosts: started.hosts, ports: started.ports })})
                    </span>
                  )}
                </span>
                <span className="font-mono text-xs text-muted-foreground">
                  {t("scan.progress", { done: progress.done, total: progress.total })}
                </span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full bg-primary transition-[width]"
                  style={{ width: `${progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0}%` }}
                />
              </div>
            </div>
          )}

          {scan.startError != null && !needsPublicConfirmation(scan.startError) && <ErrorAlert error={scan.startError} />}
          {failed?.type === "failed" && <ErrorAlert error={failed.error} />}
          {fallback?.type === "techniqueFallback" && (
            <p className="text-sm text-muted-foreground">{t("scan.synFallback", { count: fallback.hosts })}</p>
          )}
          {finished?.type === "finished" && finished.cancelled && (
            <p className="text-sm text-muted-foreground">{t("scan.cancelled")}</p>
          )}
          {findings?.type === "findings" && !scan.running && (
            <p className="flex flex-wrap items-center gap-2 text-sm" data-testid="scan-findings">
              {findings.openFindings > 0 ? (
                <ShieldAlert className="size-4 text-warning" />
              ) : (
                <ShieldCheck className="size-4 text-success" />
              )}
              {findings.openFindings > 0
                ? t("scan.findingsResult", { count: findings.openFindings })
                : t("scan.findingsNone")}
              {findings.highestSeverity && <SeverityBadge severity={findings.highestSeverity} />}
              <Link to="/findings" className="text-primary underline-offset-4 hover:underline">
                {t("scan.viewFindings")}
              </Link>
            </p>
          )}
        </CardContent>
      </Card>

      <p className="text-sm font-medium">
        {last.data && !showLive
          ? t("scan.lastScan", {
              target: last.data.scan.target,
              date: new Date(last.data.scan.startedMs ?? 0).toLocaleString(i18n.language),
              count: last.data.services.length,
            })
          : services.length > 0 && t("scan.count", { count: services.length })}
      </p>
      {groups.length === 0 && !scan.running && (
        <p className="text-sm text-muted-foreground">
          {finished?.type === "finished" || last.data ? t("scan.noOpenPorts") : t("scan.noScan")}
        </p>
      )}
      <div className="space-y-4">
        {groups.map(([ip, list]) => (
          <HostServices key={ip} ip={ip} name={names.get(ip)} services={list} />
        ))}
      </div>

      <PublicConfirmDialog
        target={askConfirm ? target : null}
        onCancel={() => setDismissedError(scan.startError)}
        onConfirm={() => {
          setDismissedError(scan.startError);
          run(true);
        }}
      />
    </div>
  );
}
