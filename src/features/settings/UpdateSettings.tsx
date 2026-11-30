import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpCircle, Check, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useLocation } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { UpdateInstallDialog } from "@/features/settings/UpdateInstallDialog";
import { formatDateTime } from "@/lib/history";
import { useAppInfo } from "@/lib/queries";
import { loadSettings, saveSetting } from "@/lib/settings";
import { UPDATES_ANCHOR, usePendingUpdate, useUpdateCheck } from "@/lib/update";

const SETTINGS_KEY = ["settings"] as const;

/** Installed version, "check now", the automatic-check switch and installing a found update. */
export function UpdateSettings() {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const settings = useQuery({ queryKey: SETTINGS_KEY, queryFn: loadSettings });
  const appInfo = useAppInfo();
  const pending = usePendingUpdate();
  const check = useUpdateCheck();
  const [saveError, setSaveError] = useState(false);
  const [installOpen, setInstallOpen] = useState(false);
  const cardRef = useRef<HTMLDivElement>(null);
  const { hash } = useLocation();

  // The header badge opens Settings at this card.
  useEffect(() => {
    if (hash === `#${UPDATES_ANCHOR}`) cardRef.current?.scrollIntoView({ block: "start" });
  }, [hash]);

  const setAutoCheck = async (enabled: boolean) => {
    try {
      await saveSetting("autoUpdateCheck", enabled);
      setSaveError(false);
      await client.invalidateQueries({ queryKey: SETTINGS_KEY });
    } catch (err) {
      console.error("Failed to save update settings", err);
      setSaveError(true);
    }
  };

  const update = pending.data ?? null;
  const result = check.data;

  return (
    <Card className="max-w-xl scroll-mt-6" id={UPDATES_ANCHOR} ref={cardRef}>
      <CardHeader>
        <CardTitle>{t("updates.title")}</CardTitle>
        <CardDescription>{t("updates.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {appInfo.data && (
          <p>
            {t("updates.installed")} <span className="font-mono">{appInfo.data.version}</span>
          </p>
        )}

        <div className="flex items-start gap-2">
          <Checkbox
            id="auto-update-check"
            className="mt-0.5"
            disabled={!settings.data}
            checked={settings.data?.autoUpdateCheck ?? true}
            onCheckedChange={(v) => void setAutoCheck(v === true)}
          />
          <div className="space-y-1">
            <Label htmlFor="auto-update-check">{t("updates.autoCheck")}</Label>
            <p className="text-xs text-muted-foreground">{t("updates.autoCheckHint")}</p>
          </div>
        </div>
        {saveError && <p className="text-xs text-destructive">{t("updates.saveError")}</p>}

        {update && (
          <div className="space-y-3 rounded-md border border-primary/40 bg-primary/5 p-3" data-testid="update-available">
            <p className="flex items-center gap-2 font-medium">
              <ArrowUpCircle className="size-4 text-primary" />
              {t("updates.available", { version: update.version })}
              {update.dateMs != null && (
                <span className="font-normal text-muted-foreground">
                  · {formatDateTime(update.dateMs, i18n.language)}
                </span>
              )}
            </p>
            {update.notes && (
              <div className="space-y-1">
                <p className="text-xs font-medium text-muted-foreground">{t("updates.notes")}</p>
                {/* Plain text only (sanitised in Rust) – never rendered as HTML. */}
                <p className="max-h-48 overflow-y-auto whitespace-pre-wrap text-xs">{update.notes}</p>
              </div>
            )}
            <Button size="sm" onClick={() => setInstallOpen(true)}>
              {t("updates.installButton")}
            </Button>
          </div>
        )}

        {result && !update && (
          <p className="flex items-center gap-1 text-muted-foreground" role="status">
            {result.state === "upToDate" && <Check className="size-4 text-emerald-600" />}
            {t(result.state === "disabled" ? "updates.disabled" : "updates.upToDate")}
          </p>
        )}
        {check.error != null && <ErrorAlert error={check.error} />}

        <Button variant="outline" size="sm" disabled={check.isPending} onClick={() => check.mutate()}>
          <RefreshCw className={check.isPending ? "animate-spin" : undefined} />
          {t(check.isPending ? "updates.checking" : "updates.checkNow")}
        </Button>

        {update && <UpdateInstallDialog update={update} open={installOpen} onClose={() => setInstallOpen(false)} />}
      </CardContent>
    </Card>
  );
}
