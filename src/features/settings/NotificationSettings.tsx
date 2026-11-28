import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, Check } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { commands, type AlertSettings } from "@/lib/bindings";
import { DEFAULT_ALERTS, loadSettings, saveSetting } from "@/lib/settings";

const SETTINGS_KEY = ["settings"] as const;

/** Alert types below the master switch, in display order. */
const TYPES = ["findings", "newDevices", "newPorts", "failures"] as const satisfies (keyof AlertSettings)[];

/** Which OS notifications scheduled scans may show, plus a test button. */
export function NotificationSettings() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const settings = useQuery({ queryKey: SETTINGS_KEY, queryFn: loadSettings });
  const [saveError, setSaveError] = useState(false);
  const test = useMutation({ mutationFn: () => commands.sendTestNotification() });

  const alerts = settings.data?.alerts ?? DEFAULT_ALERTS;

  const update = async (patch: Partial<AlertSettings>) => {
    try {
      await saveSetting("alerts", { ...alerts, ...patch });
      setSaveError(false);
      await client.invalidateQueries({ queryKey: SETTINGS_KEY });
    } catch (err) {
      console.error("Failed to save notification settings", err);
      setSaveError(true);
    }
  };

  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>{t("settings.alerts.title")}</CardTitle>
        <CardDescription>{t("settings.alerts.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-start gap-2">
          <Checkbox
            id="alerts-enabled"
            className="mt-0.5"
            disabled={!settings.data}
            checked={alerts.enabled}
            onCheckedChange={(v) => void update({ enabled: v === true })}
          />
          <Label htmlFor="alerts-enabled">{t("settings.alerts.enabled")}</Label>
        </div>

        <div className="space-y-3 pl-6">
          {TYPES.map((key) => (
            <div key={key} className="flex items-start gap-2">
              <Checkbox
                id={`alerts-${key}`}
                className="mt-0.5"
                disabled={!settings.data || !alerts.enabled}
                checked={alerts[key]}
                onCheckedChange={(v) => void update({ [key]: v === true })}
              />
              <div className="space-y-0.5">
                <Label htmlFor={`alerts-${key}`}>{t(`settings.alerts.types.${key}`)}</Label>
                <p className="text-xs text-muted-foreground">{t(`settings.alerts.hints.${key}`)}</p>
              </div>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button variant="outline" size="sm" disabled={test.isPending} onClick={() => test.mutate()}>
            <BellRing /> {t("settings.alerts.test")}
          </Button>
          {test.isSuccess && (
            <span className="flex items-center gap-1 text-xs text-emerald-600">
              <Check className="size-3" /> {t("settings.alerts.testSent")}
            </span>
          )}
        </div>
        <p className="text-xs text-muted-foreground">{t("settings.alerts.testHint")}</p>
        {test.error != null && <ErrorAlert error={test.error} />}
        {saveError && <p className="text-xs text-destructive">{t("settings.alerts.saveError")}</p>}
      </CardContent>
    </Card>
  );
}
