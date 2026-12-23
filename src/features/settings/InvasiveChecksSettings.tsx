import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { commands, type InvasiveChecks } from "@/lib/bindings";

const INVASIVE_KEY = ["invasiveChecks"] as const;

/**
 * Opt-in invasive checks. The backend stores them (with an audit entry) and
 * scans read them there, so this is not part of settings.json.
 */
export function InvasiveChecksSettings() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const checks = useQuery({ queryKey: INVASIVE_KEY, queryFn: () => commands.invasiveChecks() });
  const save = useMutation({
    mutationFn: (next: InvasiveChecks) => commands.setInvasiveChecks(next),
    onSuccess: (stored) => client.setQueryData(INVASIVE_KEY, stored),
  });
  const error = checks.error ?? save.error;

  return (
    <Card className="max-w-xl border-destructive/40">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {t("settings.invasive.title")}
          <Badge variant="destructive">{t("settings.invasive.badge")}</Badge>
        </CardTitle>
        <CardDescription>{t("settings.invasive.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-start gap-2">
          <Checkbox
            id="invasive-snmp-public"
            className="mt-0.5"
            disabled={!checks.data || save.isPending}
            checked={checks.data?.snmpPublic ?? false}
            onCheckedChange={(v) => save.mutate({ snmpPublic: v === true })}
          />
          <div className="space-y-1">
            <Label htmlFor="invasive-snmp-public">{t("settings.invasive.snmpPublic")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings.invasive.snmpPublicHint")}</p>
          </div>
        </div>
        <p className="text-xs text-muted-foreground">{t("settings.invasive.scope")}</p>
        {error != null && <ErrorAlert error={error} />}
      </CardContent>
    </Card>
  );
}
