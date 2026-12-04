import { Flame } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { SecuritySummary } from "@/lib/bindings";
import { RISK_CLASS, SEVERITIES } from "@/lib/security";
import { cn } from "@/lib/utils";

/** Big risk score with the level label. */
export function RiskScore({ summary, compact = false }: { summary: SecuritySummary; compact?: boolean }) {
  const { t } = useTranslation();
  return (
    <div className="flex items-baseline gap-2" data-testid="risk-score">
      <span className={cn("font-semibold tabular-nums", compact ? "text-3xl" : "text-5xl", RISK_CLASS[summary.level])}>
        {summary.score}
      </span>
      <span className="text-muted-foreground">/ 100</span>
      <span className={cn("font-medium", RISK_CLASS[summary.level])}>{t(`findings.riskLevel.${summary.level}`)}</span>
    </div>
  );
}

export function SeverityCountsRow({ summary }: { summary: SecuritySummary }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      {SEVERITIES.map((s) => (
        <span key={s} className="flex items-center gap-1">
          <SeverityBadge severity={s} />
          <span className="tabular-nums">{summary.counts[s]}</span>
        </span>
      ))}
      {summary.kev > 0 && (
        <span className="flex items-center gap-1 font-medium text-destructive">
          <Flame className="size-4" />
          {t("findings.summary.kev", { count: summary.kev })}
        </span>
      )}
    </div>
  );
}

export function RiskSummary({ summary, names }: { summary: SecuritySummary; names: Map<string, string | null> }) {
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("findings.summary.title")}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-[auto_1fr]">
        <div className="space-y-2">
          <RiskScore summary={summary} />
          <p className="max-w-xs text-xs text-muted-foreground">{t("findings.summary.scoreHint")}</p>
        </div>
        <div className="space-y-3">
          <SeverityCountsRow summary={summary} />
          <p className="text-xs text-muted-foreground">
            {t("findings.summary.open", { count: summary.open })} ·{" "}
            {t("findings.summary.ignored", { count: summary.ignored })} ·{" "}
            {t("findings.summary.resolved", { count: summary.resolved })}
          </p>
          {summary.hosts.length > 0 && (
            <div>
              <p className="mb-1 text-sm font-medium">{t("findings.summary.hosts")}</p>
              <ul className="space-y-1 text-sm">
                {summary.hosts.slice(0, 5).map((h) => (
                  <li key={h.ip} className="flex items-center gap-3">
                    <span className={cn("w-10 text-right font-semibold tabular-nums", RISK_CLASS[h.level])}>
                      {h.score}
                    </span>
                    <span className="font-mono text-xs">{h.ip}</span>
                    {names.get(h.ip) && (
                      <span className="truncate text-xs text-muted-foreground">{names.get(h.ip)}</span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
