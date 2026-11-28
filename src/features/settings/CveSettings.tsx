import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ExternalLink } from "@/components/ExternalLink";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { loadSettings, saveSetting } from "@/lib/settings";

const SETTINGS_KEY = ["settings"] as const;
const API_KEY_URL = "https://nvd.nist.gov/developers/request-an-api-key";

/** Online CVE lookup toggle and the optional NVD API key. */
export function CveSettings() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const settings = useQuery({ queryKey: SETTINGS_KEY, queryFn: loadSettings });
  const [apiKey, setApiKey] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState(false);

  // Show the stored key once settings arrive (until the user edits it).
  const storedKey = settings.data?.nvdApiKey ?? "";
  const keyValue = apiKey ?? storedKey;

  /** Run a save; failures are shown, not thrown. */
  const persist = async (write: () => Promise<void>) => {
    try {
      await write();
      setError(false);
      await client.invalidateQueries({ queryKey: SETTINGS_KEY });
      return true;
    } catch (err) {
      console.error("Failed to save CVE settings", err);
      setError(true);
      return false;
    }
  };

  const submitKey = async (e: FormEvent) => {
    e.preventDefault();
    if (await persist(() => saveSetting("nvdApiKey", keyValue.trim()))) {
      setApiKey(null);
      setSaved(true);
    }
  };

  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>{t("settings.cve.title")}</CardTitle>
        <CardDescription>{t("settings.cve.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-start gap-2">
          <Checkbox
            id="cve-online"
            className="mt-0.5"
            disabled={!settings.data}
            checked={settings.data?.cveOnlineLookup ?? true}
            onCheckedChange={(v) => void persist(() => saveSetting("cveOnlineLookup", v === true))}
          />
          <div className="space-y-1">
            <Label htmlFor="cve-online">{t("settings.cve.online")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings.cve.onlineHint")}</p>
          </div>
        </div>

        <form onSubmit={(e) => void submitKey(e)} className="space-y-1.5">
          <Label htmlFor="nvd-api-key">{t("settings.cve.apiKey")}</Label>
          <div className="flex gap-2">
            <Input
              id="nvd-api-key"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={keyValue}
              placeholder={t("settings.cve.apiKeyPlaceholder")}
              disabled={!settings.data}
              onChange={(e) => {
                setApiKey(e.target.value);
                setSaved(false);
              }}
            />
            <Button type="submit" variant="outline" disabled={!settings.data || keyValue.trim() === storedKey}>
              {t("settings.cve.save")}
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">
            {t("settings.cve.apiKeyHint")} <ExternalLink href={API_KEY_URL}>{t("settings.cve.getKey")}</ExternalLink>
          </p>
          {saved && (
            <p className="flex items-center gap-1 text-xs text-emerald-600">
              <Check className="size-3" /> {t("settings.cve.saved")}
            </p>
          )}
          {error && <p className="text-xs text-destructive">{t("settings.cve.saveError")}</p>}
        </form>

        <p className="text-xs text-muted-foreground">{t("findings.vuln.attribution")}</p>
      </CardContent>
    </Card>
  );
}
