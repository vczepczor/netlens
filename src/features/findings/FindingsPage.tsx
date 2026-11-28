import { useMemo, useState } from "react";
import { Radar, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { FindingsTable } from "@/features/findings/FindingsTable";
import { RiskSummary } from "@/features/findings/RiskSummary";
import { VulnDataCard } from "@/features/findings/VulnDataCard";
import type { Severity } from "@/lib/bindings";
import { ipSortKey, useLastDiscovery } from "@/lib/discovery";
import { SEVERITIES, isOpen, useFindings, useSecurityRules, useSecuritySummary } from "@/lib/security";

type StatusFilter = "open" | "reviewed" | "all";

export function FindingsPage() {
  const { t } = useTranslation();
  const [searchParams] = useSearchParams();
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<StatusFilter>("open");
  const [host, setHost] = useState<string>(searchParams.get("host") ?? "all");

  const findings = useFindings(status === "all");
  const summary = useSecuritySummary();
  const rules = useSecurityRules();
  const discovery = useLastDiscovery();

  const names = useMemo(
    () => new Map((discovery.data?.hosts ?? []).map((h) => [h.ip, h.displayName])),
    [discovery.data],
  );
  const hosts = useMemo(
    () => [...new Set((findings.data ?? []).map((f) => f.hostIp))].sort((a, b) => ipSortKey(a) - ipSortKey(b)),
    [findings.data],
  );
  const visible = useMemo(
    () =>
      (findings.data ?? []).filter(
        (f) =>
          (severity === "all" || f.severity === severity) &&
          (host === "all" || f.hostIp === host) &&
          (status !== "open" || isOpen(f)),
      ),
    [findings.data, severity, host, status],
  );
  const total = findings.data?.length ?? 0;

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("findings.title")}</h1>
        <p className="text-muted-foreground">{t("findings.subtitle")}</p>
      </header>

      <div className="grid gap-6 xl:grid-cols-[2fr_1fr]">
        {summary.data && <RiskSummary summary={summary.data} names={names} />}
        <VulnDataCard />
      </div>

      {(findings.error ?? summary.error) && <ErrorAlert error={findings.error ?? summary.error} />}

      <div className="flex flex-wrap items-end gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="filter-severity">{t("findings.filters.severity")}</Label>
          <NativeSelect
            id="filter-severity"
            className="w-40"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity | "all")}
          >
            <option value="all">{t("findings.filters.all")}</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {t(`findings.severity.${s}`)}
              </option>
            ))}
          </NativeSelect>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="filter-status">{t("findings.filters.status")}</Label>
          <NativeSelect
            id="filter-status"
            className="w-64"
            value={status}
            onChange={(e) => setStatus(e.target.value as StatusFilter)}
          >
            <option value="open">{t("findings.filters.statusOpen")}</option>
            <option value="reviewed">{t("findings.filters.statusReviewed")}</option>
            <option value="all">{t("findings.filters.statusAll")}</option>
          </NativeSelect>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="filter-host">{t("findings.filters.device")}</Label>
          <NativeSelect id="filter-host" className="w-52" value={host} onChange={(e) => setHost(e.target.value)}>
            <option value="all">{t("findings.filters.allDevices")}</option>
            {/* Keep a host from the URL selectable even before data loads. */}
            {host !== "all" && !hosts.includes(host) && <option value={host}>{host}</option>}
            {hosts.map((ip) => (
              <option key={ip} value={ip}>
                {names.get(ip) ? `${ip} – ${names.get(ip)}` : ip}
              </option>
            ))}
          </NativeSelect>
        </div>
        <p className="ml-auto text-sm text-muted-foreground">{t("findings.shown", { shown: visible.length, total })}</p>
      </div>

      {findings.data && total === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
            <ShieldCheck className="size-10 text-emerald-600" />
            <p className="font-medium">{t("findings.empty")}</p>
            <p className="max-w-md text-sm text-muted-foreground">{t("findings.emptyHint")}</p>
            <Button asChild variant="outline">
              <Link to="/scan">
                <Radar /> {t("findings.goScan")}
              </Link>
            </Button>
          </CardContent>
        </Card>
      ) : visible.length === 0 && findings.data ? (
        <p className="text-sm text-muted-foreground">{t("findings.emptyFiltered")}</p>
      ) : (
        <Card className="py-0">
          <CardContent className="px-0">
            <FindingsTable findings={visible} rules={rules.data} names={names} />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
