import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { commands } from "@/lib/bindings";
import { loadSettings, saveSetting } from "@/lib/settings";

const SETTINGS_KEY = ["settings"] as const;
const AUTOSTART_KEY = ["autostart"] as const;

/** Start at sign-in and keep running in the tray when the window closes. */
export function BackgroundSettings() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const settings = useQuery({ queryKey: SETTINGS_KEY, queryFn: loadSettings });
  // The OS (registry / launch agent) is the source of truth for autostart.
  const autostart = useQuery({ queryKey: AUTOSTART_KEY, queryFn: () => commands.getAutostart() });
  const setAutostart = useMutation({
    mutationFn: (enabled: boolean) => commands.setAutostart(enabled),
    onSuccess: (enabled) => client.setQueryData(AUTOSTART_KEY, enabled),
  });
  const [saveError, setSaveError] = useState(false);

  const saveHideOnClose = async (value: boolean) => {
    try {
      await saveSetting("hideOnClose", value);
      setSaveError(false);
      await client.invalidateQueries({ queryKey: SETTINGS_KEY });
    } catch (err) {
      console.error("Failed to save the background setting", err);
      setSaveError(true);
    }
  };

  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>{t("settings.background.title")}</CardTitle>
        <CardDescription>{t("settings.background.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-start gap-2">
          <Checkbox
            id="autostart"
            className="mt-0.5"
            disabled={autostart.data === undefined || setAutostart.isPending}
            checked={autostart.data ?? false}
            onCheckedChange={(v) => setAutostart.mutate(v === true)}
          />
          <div className="space-y-0.5">
            <Label htmlFor="autostart">{t("settings.background.autostart")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings.background.autostartHint")}</p>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Checkbox
            id="hide-on-close"
            className="mt-0.5"
            disabled={!settings.data}
            checked={settings.data?.hideOnClose ?? true}
            onCheckedChange={(v) => void saveHideOnClose(v === true)}
          />
          <div className="space-y-0.5">
            <Label htmlFor="hide-on-close">{t("settings.background.hideOnClose")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings.background.hideOnCloseHint")}</p>
          </div>
        </div>
        {(autostart.error ?? setAutostart.error) != null && <ErrorAlert error={autostart.error ?? setAutostart.error} />}
        {saveError && <p className="text-xs text-destructive">{t("settings.background.saveError")}</p>}
      </CardContent>
    </Card>
  );
}
