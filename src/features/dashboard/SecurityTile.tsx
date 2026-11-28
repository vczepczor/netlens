import { ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RiskScore, SeverityCountsRow } from "@/features/findings/RiskSummary";
import { useSecuritySummary } from "@/lib/security";

/** Risk score on the first screen, linking to the Findings screen. */
export function SecurityTile() {
  const { t } = useTranslation();
  const summary = useSecuritySummary();
  const s = summary.data;
  if (!s) return null;
  const nothingYet = s.open === 0 && s.ignored === 0 && s.resolved === 0;

  return (
    <Card className="max-w-2xl" data-testid="security-tile">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldAlert className="size-4" />
          {t("findings.tile.title")}
        </CardTitle>
        <CardAction>
          <Button asChild size="sm" variant="outline">
            <Link to="/findings">{t("findings.tile.details")}</Link>
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-3">
        {nothingYet ? (
          <p className="text-sm text-muted-foreground">{t("findings.tile.noData")}</p>
        ) : (
          <>
            <RiskScore summary={s} compact />
            <SeverityCountsRow summary={s} />
          </>
        )}
      </CardContent>
    </Card>
  );
}
