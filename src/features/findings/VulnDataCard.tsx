import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Database, Loader2, RefreshCw, Square, WifiOff } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { invalidateSecurity, latestRefreshProgress, useVulnRefresh, useVulnStatus } from "@/lib/security";

const ERROR_CODES = ["network", "rateLimited", "http", "parse", "cancelled"] as const;
type ErrorCode = (typeof ERROR_CODES)[number];

function isErrorCode(code: string | null | undefined): code is ErrorCode {
  return ERROR_CODES.includes(code as ErrorCode);
}

function formatDate(ms: number | null, locale: string) {
  return ms == null ? null : new Date(ms).toLocaleString(locale);
}

/** Freshness of the offline CVE/KEV data and a manual update. */
export function VulnDataCard() {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const status = useVulnStatus();
  const refresh = useVulnRefresh();

  const finished = refresh.events.find((e) => e.type === "finished");
  const failed = refresh.events.find((e) => e.type === "failed");
  const progress = latestRefreshProgress(refresh.events);
  const done = finished !== undefined || failed !== undefined;
  useEffect(() => {
    if (done) invalidateSecurity(client);
  }, [done, client]);

  const s = status.data;
  const lastError = s?.lastError;
  const kevDate = formatDate(s?.kevUpdatedMs ?? null, i18n.language);
  const nvdDate = formatDate(s?.nvdUpdatedMs ?? null, i18n.language);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Database className="size-4" />
          {t("findings.vuln.title")}
        </CardTitle>
        <CardAction>
          {refresh.running ? (
            <Button size="sm" variant="outline" onClick={refresh.cancel}>
              <Square /> {t("findings.vuln.cancel")}
            </Button>
          ) : (
            <Button size="sm" variant="outline" onClick={() => void refresh.run()}>
              <RefreshCw /> {t("findings.vuln.refresh")}
            </Button>
          )}
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {s && (
          <ul className="space-y-0.5 text-muted-foreground">
            <li>
              {s.kevEntries > 0
                ? t("findings.vuln.kev", { count: s.kevEntries, version: s.kevVersion ?? "—", date: kevDate ?? "—" })
                : t("findings.vuln.kevNever")}
            </li>
            <li>{nvdDate ? t("findings.vuln.nvd", { date: nvdDate }) : t("findings.vuln.nvdNever")}</li>
            <li>{t("findings.vuln.cached", { count: s.cachedProducts })}</li>
          </ul>
        )}
        {isErrorCode(lastError) && !refresh.running && (
          <p className="flex items-center gap-2 text-amber-600" role="status">
            <WifiOff className="size-4 shrink-0" />
            {t(`findings.vuln.error.${lastError}`)}
          </p>
        )}
        {refresh.running && (
          <p className="flex items-center gap-2" data-testid="vuln-progress">
            <Loader2 className="size-4 animate-spin" />
            {progress
              ? t("findings.vuln.refreshing", { done: progress.done, total: progress.total })
              : t("findings.vuln.refreshingKev")}
          </p>
        )}
        {finished?.type === "finished" && !finished.error && (
          <p className="text-emerald-600">{t("findings.vuln.refreshDone", { count: finished.fetched })}</p>
        )}
        {refresh.startError != null && <ErrorAlert error={refresh.startError} />}
        {failed?.type === "failed" && <ErrorAlert error={failed.error} />}
        <p className="text-xs text-muted-foreground">{t("findings.vuln.attribution")}</p>
      </CardContent>
    </Card>
  );
}
